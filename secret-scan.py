#!/usr/bin/env python3
"""
secret-scan.py — Alat PERTAHANAN: memindai file/commit untuk kebocoran
secret/kredensial (API keys, token, password) sebelum di-push ke git.
Dapat dipakai sebagai pre-commit hook.

Mendeteksi (tren 2026 — kebocoran secret penyebab utama supply-chain attack):
  - Private/API keys (AWS, GCP, Azure, GitHub, Slack, Stripe, dsb.)
  - Tokens JWT, OAuth, bearer token
  - Password / koneksi DB (mysql://, postgres://, mongodb://)
  - Kredensial di config (.env, config files)
  - Kunci privat (BEGIN PRIVATE KEY)

Pemakaian:
    python3 secret-scan.py <path> [path...]        # scan file/folder
    python3 secret-scan.py --git <repo_dir>         # scan staged changes
    python3 secret-scan.py --report out.json <path>

Keluar (exit code 1) jika ditemukan secret agar cocok utk pre-commit hook.
"""

import os
import re
import sys
import json
import argparse
import subprocess

# (nama, regex, level)
PATTERNS = [
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}", "high"),
    ("AWS Secret", r"(?i)aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]", "high"),
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}", "high"),
    ("GitHub Token", r"gh[pousr]_[0-9A-Za-z]{36,255}", "high"),
    ("GitHub OAuth", r"gho_[0-9A-Za-z]{36,255}", "high"),
    ("Slack Token", r"xox[baprs]-[0-9A-Za-z\-]{10,}", "high"),
    ("Slack Webhook", r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/", "high"),
    ("Stripe Key", r"(?i)sk_live_[0-9a-zA-Z]{24,}", "high"),
    ("Stripe Publishable", r"(?i)pk_live_[0-9a-zA-Z]{24,}", "low"),
    ("JWT", r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+", "high"),
    ("Bearer Token", r"(?i)bearer [0-9a-zA-Z\-._~+/]+=*", "medium"),
    ("Private Key", r"-----BEGIN (?:RSA|EC|OPENSSH|DSA|PRIVATE) KEY-----", "high"),
    ("SendGrid", r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}", "high"),
    ("Heroku API", r"(?i)heroku[a-z0-9_]*['\"]?\s*[:=]\s*['\"]?[0-9a-f]{32,}", "high"),
    ("Twilio API", r"SK[0-9a-fA-F]{32}", "high"),
    ("Azure Storage", r"(?i)AccountKey[=:]\s*[0-9a-zA-Z+/]{80,}", "high"),
    ("GCP Service Account", r"\"type\":\s*\"service_account\"", "high"),
    ("MySQL URI", r"mysql://[^\\s'\"$]+:[^\\s'\"$]+@", "high"),
    ("PostgreSQL URI", r"postgres(ql)?://[^\\s'\"$]+:[^\\s'\"$]+@", "high"),
    ("MongoDB URI", r"mongodb(\+srv)?://[^\\s'\"$]+:[^\\s'\"$]+@", "high"),
    ("Redis URI", r"redis://[^\\s'\"$]*:[^\\s'\"$]*@", "medium"),
    ("Generic Password Assign", r"(?i)(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\\s]{6,}['\"]", "medium"),
]

# Ekstensi yang disarankan di-skip (binary, dll.)
SKIP_EXTS = {".apk", ".dmg", ".exe", ".zip", ".jar", ".png", ".jpg", ".jpeg",
             ".gif", ".pdf", ".ico", ".woff", ".woff2", ".ttf", ".so", ".dll"}


def scan_text(text, filename):
    findings = []
    for name, regex, level in PATTERNS:
        for m in re.finditer(regex, text):
            val = m.group(0)
            # dedupe per file per pattern (bisa banyak)
            findings.append({"file": filename, "pattern": name, "level": level,
                             "match": _mask(val)})
    return findings


def _mask(val, keep=6):
    if len(val) <= keep * 2:
        return val
    return val[:keep] + "..." + val[-4:]


def scan_file(path):
    findings = []
    try:
        ext = os.path.splitext(path)[1].lower()
        if ext in SKIP_EXTS:
            return findings
        size = os.path.getsize(path)
        if size > 5 * 1024 * 1024:
            return findings
        text = open(path, "r", encoding="utf-8", errors="ignore").read()
    except (OSError, UnicodeError):
        return findings
    return scan_text(text, path)


def scan_dir(root):
    findings = []
    for r, dirs, fs in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules",
                                                "__pycache__", "venv", ".venv")]
        for f in fs:
            findings.extend(scan_file(os.path.join(r, f)))
    return findings


def scan_git(repo_dir):
    """Scan file yang di-stage di repo git (untuk pre-commit)."""
    findings = []
    try:
        out = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            capture_output=True, text=True, cwd=repo_dir).stdout
        files = [f for f in out.splitlines() if f.strip()]
    except Exception:
        return findings
    for f in files:
        # skip deleted
        full = os.path.join(repo_dir, f)
        if os.path.isfile(full):
            findings.extend(scan_file(full))
    return findings


def main():
    ap = argparse.ArgumentParser(description="Secret scanner (defensive, pre-commit)")
    ap.add_argument("paths", nargs="*", help="file/folder")
    ap.add_argument("--git", metavar="DIR", help="scan staged changes di repo git")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil ke JSON")
    args = ap.parse_args()

    findings = []
    if args.git:
        findings = scan_git(args.git)
        print(f"[git] memindai staged changes di {args.git}")
    else:
        for p in (args.paths or []):
            if os.path.isdir(p):
                findings.extend(scan_dir(p))
            elif os.path.isfile(p):
                findings.extend(scan_file(p))

    if not findings:
        print("Tidak ada secret ditemukan.")
        return 0

    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], []).append(f)

    total_high = 0
    for path, items in by_file.items():
        print(f"\n[{path}]")
        for i in items:
            sev = i["level"]
            if sev == "high":
                total_high += 1
            print(f"  [{'!' if sev=='high' else '~'}] {i['pattern']} ({sev}): {i['match']}")

    print(f"\n{'='*60}\nTotal temuan: {len(findings)} (high: {total_high})")
    print("PENTING: JANGAN commit secret! Revoke & ganti jika sudah ter-push.")
    if args.report:
        with open(args.report, "w") as f:
            json.dump(findings, f, indent=2)
        print(f"Laporan disimpan: {args.report}")
    # exit 1 agar cocok utk pre-commit hook (blokir jika ada secret)
    return 1 if total_high else 0


if __name__ == "__main__":
    sys.exit(main())
