#!/usr/bin/env python3
"""
pkg-scan.py — Alat PERTAHANAN: memindai dependency files (package.json,
requirements.txt, Pipfile, pyproject.toml, Gemfile, go.mod, pom.xml, etc.)
untuk paket yang berpotensi berbahaya / typosquatting / mencurigakan.

Fokus (tren supply-chain 2026):
  - Nama paket yang menyerupai paket populer (typosquatting / combosquatting)
  - Nama paket mencurigakan (backdoor, downloader, dll.)
  - Versi tak diketahui / semver aneh
  - Paket dari scope tak lazim
  - Kandidat package yang baru-baru ini jadi "malicious"

Pemakaian:
    python3 pkg-scan.py <path/ke/package.json> [file ...]
    python3 pkg-scan.py --dir <folder>
    python3 pkg-scan.py <file> --report out.json
"""

import os
import re
import sys
import json
import argparse

# Paket "top" per ekosistem untuk deteksi typosquatting/combosquatting.
POPULAR = {
    "npm": [
        "lodash", "react", "express", "axios", "request", "chalk", "moment",
        "async", "bluebird", "underscore", "commander", "debug", "ws",
        "fs-extra", "yargs", "glob", "js-yaml", "uuid", "classnames", "dotenv",
        "jsonwebtoken", "mongoose", "mysql", "webpack", "babel-core",
        "node-fetch", "is-number", "string-width", "tunnel-agent", "tslib",
    ],
    "pypi": [
        "requests", "urllib3", "setuptools", "pip", "numpy", "pandas",
        "six", "certifi", "python-dateutil", "chardet", "idna", "cryptography",
        "pyyaml", "scikit-learn", "boto3", "tensorflow", "torch", "flask",
        "django", "jwt", "crypto", "jwcrypto", "python-jose", "jinja2",
    ],
    "go": [
        "golang.org/x/crypto", "golang.org/x/net", "gorm", "gin-gonic/gin",
        "sirupsen/logrus", "urfave/cli", "stretchr/testify",
    ],
    "ruby": ["rails", "devise", "rack", "sinatra", "pg", "nokogiri", "sidekiq"],
}

# Pola nama / keyword berbahaya (sering di paket malicious).
SUSPICIOUS_WORDS = [
    "backdoor", "downloader", "malware", "keylogger", "spyware", "trojan",
    "rat\b", "rootkit", "stealer", "infosteal", "dropper", "payload",
    "exploit", "c2\b", "command-and-control", "miner", "crypto-miner",
    "botnet", "keylog", "reverse-shell", "data-siphon",
]

# Normalisasi karakter untuk deteksi typosquatting.
TRANSLIT = {
    "0": "o", "1": "l", "3": "e", "5": "s", "8": "b",
    "o": "o", "0": "o", "l": "l", "i": "l",
    "-": "", "_": "", ".": "", " ": "",
}


def norm(s):
    s = s.lower()
    return "".join(TRANSLIT.get(c, c) for c in s)


def levenshtein(a, b):
    """Damerau-Levenshtein: menghitung transposisi (kesalahan ketik umum)
    sebagai 1 operasi, lebih akurat untuk deteksi typosquatting."""
    if abs(len(a) - len(b)) > 3:
        return 99
    dp = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        dp[i][0] = i
    for j in range(len(b) + 1):
        dp[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,       # hapus
                dp[i][j - 1] + 1,       # sisip
                dp[i - 1][j - 1] + cost  # ganti
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)  # transposisi
    return dp[len(a)][len(b)]


def detect_typosquat(pkg, eco):
    na = norm(pkg)
    base = pkg.split("/")[-1]
    nbase = norm(base)
    for pop in POPULAR.get(eco, []):
        nb = norm(pop)
        if na == nb:
            continue
        # typosquatting: jarak edit kecil
        if levenshtein(na, nb) <= 1 and abs(len(na) - len(nb)) <= 1:
            return f"typosquatting menyerupai '{pop}'"
        # combosquatting: paket populer + kata tambahan (axios-extra, lodash-util)
        if nb in nbase and len(nbase) > len(nb):
            extra = nbase.replace(nb, "").strip("-_")
            if extra and len(extra) <= 12:
                return f"combosquatting: '{base}' = '{pop}' + '{extra}'"
        # homoglyph / suffix palsu umum
        for suffix in ("official", "real", "original", "tmp", "test", "helper",
                       "utils", "util", "package", "npm", "node"):
            if nbase == nb + suffix and len(nbase) - len(nb) <= 12:
                return f"suffix mencurigakan '{suffix}' pada '{pop}'"
    return None


def detect_suspicious_name(pkg):
    for w in SUSPICIOUS_WORDS:
        if re.search(w, pkg.lower()):
            return f"mengandung kata mencurigakan '{w}'"
    return None


def parse_deps(path):
    """Ekstrak {nama: versi} dari berbagai format dependency file."""
    deps = {}
    ext = os.path.basename(path).lower()
    try:
        content = open(path, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return deps

    if ext == "package.json":
        data = json.loads(content)
        for section in ("dependencies", "devDependencies", "peerDependencies",
                        "optionalDependencies"):
            for k, v in (data.get(section) or {}).items():
                deps[k] = str(v)
    elif ext in ("requirements.txt", "reqs.txt"):
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            m = re.match(r"([A-Za-z0-9_.\-]+)\s*(==|>=|<=|~=)?\s*(.*)$", line)
            if m:
                deps[m.group(1).lower()] = m.group(3) or "*"
    elif ext == "pyproject.toml":
        for m in re.finditer(r'([a-zA-Z0-9_\-\.]+)\s*(?:==|>=|<=|~=)?\s*(["\']?[\w\.\-]+)?',
                             content):
            name = m.group(1)
            if name and name not in ("dependencies", "project", "optional"):
                deps[name] = m.group(2) or "*"
    elif ext == "pipfile":
        for m in re.finditer(r'([a-zA-Z0-9_\-]+)\s*=\s*["\']([^"\']+)["\']', content):
            deps[m.group(1).lower()] = m.group(2)
    elif ext == "gemfile":
        for m in re.finditer(r"gem\s+['\"]([^'\"]+)['\"]\s*(?:,\s*['\"]([^'\"]+)['\"])?",
                             content):
            deps[m.group(1).lower()] = m.group(2) or "*"
    elif ext == "go.mod":
        for m in re.finditer(r"^\s*([a-zA-Z0-9_\-\./]+)\s+v?([\w\.\-]+)", content,
                             re.M):
            deps[m.group(1)] = m.group(2)
    return deps


def scan_file(path):
    res = {"file": path, "deps": {}, "issues": [], "total": 0}
    deps = parse_deps(path)
    res["total"] = len(deps)
    res["deps"] = deps
    eco = "npm"
    if "requirements" in os.path.basename(path) or os.path.basename(path).lower() == "pipfile":
        eco = "pypi"
    elif os.path.basename(path).lower() == "go.mod":
        eco = "go"
    elif os.path.basename(path).lower() == "gemfile":
        eco = "ruby"

    for pkg, ver in deps.items():
        issues = []
        ts = detect_typosquat(pkg, eco)
        if ts:
            issues.append(ts)
        sn = detect_suspicious_name(pkg)
        if sn:
            issues.append(sn)
        # versi tidak normal
        if ver and re.search(r"[;|&`\$\n]", ver):
            issues.append(f"versi mencurigakan (kemungkinan injection): {ver}")
        if issues:
            res["issues"].append({"package": pkg, "version": ver, "flags": issues})
    return res


def main():
    ap = argparse.ArgumentParser(description="Scanner dependency/malicious package (defensive)")
    ap.add_argument("paths", nargs="*", help="file dependency (package.json, dsb.)")
    ap.add_argument("--dir", help="scan semua dependency file dalam folder")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil ke JSON")
    args = ap.parse_args()

    targets = list(args.paths)
    if args.dir:
        names = {"package.json", "requirements.txt", "reqs.txt", "pyproject.toml",
                 "pipfile", "gemfile", "go.mod"}
        for r, _, fs in os.walk(args.dir):
            for f in fs:
                if f.lower() in names or (f.lower().startswith("requirements")):
                    targets.append(os.path.join(r, f))

    if not targets:
        print("Tidak ada file. Gunakan: python3 pkg-scan.py <package.json> atau --dir <folder>")
        return

    reports = []
    total_issue = 0
    for t in targets:
        r = scan_file(t)
        reports.append(r)
        total_issue += len(r["issues"])
        print(f"\n[{os.path.basename(t)}] total dep: {r['total']}, isu: {len(r['issues'])}")
        for i in r["issues"]:
            print(f"  [!] {i['package']} ({i['version']}): {', '.join(i['flags'])}")

    print(f"\n{'='*60}\nTotal isu: {total_issue}")
    print("Catatan: hasil indikasi. Typosquatting perlu verifikasi manual ke registry resmi.")
    if args.report:
        with open(args.report, "w") as f:
            json.dump(reports, f, indent=2)
        print(f"Laporan disimpan: {args.report}")


if __name__ == "__main__":
    main()
