#!/usr/bin/env python3
"""
wp-payload-scanner.py — Alat PERTAHANAN: memindai instalasi WordPress/PHP
untuk mendeteksi payload berbahaya (webshell, kode injeksi, obfuscation).

Pemakaian:
    python3 wp-payload-scanner.py <root> [--json]
    python3 wp-payload-scanner.py <root> --quiet
"""

import os
import re
import sys
import json
import argparse

DANGER_FNS = {
    "eval": "high",
    "assert": "high",
    "preg_replace": "high",
    "create_function": "high",
    "system": "high",
    "exec": "high",
    "shell_exec": "high",
    "passthru": "high",
    "proc_open": "high",
    "popen": "high",
    "pcntl_exec": "high",
    "base64_decode": "medium",
    "gzinflate": "medium",
    "gzuncompress": "medium",
    "str_rot13": "medium",
    "pack": "low",
}

SUSPICIOUS_TOKENS = [
    (r"\$_(GET|POST|REQUEST|COOKIE)\[", "high"),
    (r"chr\s*\(\s*\d+", "medium"),
    (r"\$_?(GLOBALS|SERVER)\[\"[^\"]+\"\]\s*\(", "high"),
    (r"\$[a-z_][a-zA-Z0-9_]*\s*\(", "medium"),
]

EXCLUDE_DIRS = {
    "wp-content/uploads",
    "node_modules",
    "vendor",
    "cache",
    "wp-content/cache",
    ".git",
}

PHP_EXTS = {"php", "phtml", "php3", "php4", "php5", "php7", "phar"}
MAX_SIZE = 5 * 1024 * 1024
MAX_DEPTH = 20


def is_excluded(rel, exclude_dirs):
    for d in exclude_dirs:
        if rel == d or rel.startswith(d + "/"):
            return True
    return False


def strip_comments(content):
    content = re.sub(r"/\*.*?\*/", "", content, flags=re.S)
    lines = []
    for line in content.split("\n"):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("#"):
            continue
        lines.append(line)
    return "\n".join(lines)


def scan_file(abs_path, root):
    findings = []

    try:
        content = open(abs_path, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return None

    if len(content) > MAX_SIZE:
        return None

    stripped = strip_comments(content)

    # fungsi berbahaya
    for fn, sev in DANGER_FNS.items():
        if re.search(r"\b" + re.escape(fn) + r"\s*\(", stripped):
            findings.append({"type": "danger_fn", "detail": f"{fn}()", "severity": sev})

    # preg_replace dengan modifier /e
    if re.search(r"preg_replace\s*\(\s*['\"][^'\"]*e['\"\s]", stripped):
        findings.append({"type": "preg_e", "detail": "preg_replace modifier /e", "severity": "high"})

    # token obfuscation
    for regex, sev in SUSPICIOUS_TOKENS:
        if re.search(regex, content):
            findings.append({"type": "token", "detail": regex, "severity": sev})

    # blob base64 / hex panjang
    if re.search(r"[A-Za-z0-9+/]{80,}={0,2}", content):
        findings.append({"type": "base64_blob", "detail": "blob base64 panjang", "severity": "medium"})
    if re.search(r"[0-9a-fA-F]{80,}", content):
        findings.append({"type": "hex_blob", "detail": "blob hex panjang", "severity": "medium"})

    # eval/assert dengan argumen dinamis
    if re.search(r"\b(?:eval|assert)\s*\([^)]*\$[\s\w_\->\[\]]+", stripped):
        findings.append({"type": "dynamic_eval", "detail": "eval/assert argumen dinamis", "severity": "high"})

    if findings:
        rel = os.path.relpath(abs_path, root)
        return {
            "file": rel,
            "size": os.path.getsize(abs_path),
            "issues": findings,
        }
    return None


def main():
    ap = argparse.ArgumentParser(description="Scanner payload web PHP/WordPress (defensive)")
    ap.add_argument("root", help="root instalasi WordPress/PHP")
    ap.add_argument("--json", action="store_true", help="output JSON")
    ap.add_argument("--quiet", action="store_true", help="hanya tampilkan file bermasalah")
    args = ap.parse_args()

    root = os.path.realpath(args.root)
    if not os.path.isdir(root):
        print(f"Error: direktori tidak ditemukan: {root}", file=sys.stderr)
        sys.exit(2)

    findings = []
    checked = 0

    for dirpath, dirnames, filenames in os.walk(root):
        depth = dirpath[len(root):].count(os.sep)
        if depth > MAX_DEPTH:
            dirnames[:] = []
            continue

        rel_dir = os.path.relpath(dirpath, root)
        dirnames[:] = [d for d in dirnames
                       if not is_excluded(os.path.join(rel_dir, d), EXCLUDE_DIRS)]

        for fname in filenames:
            if "." not in fname:
                continue
            ext = fname.rsplit(".", 1)[1].lower()
            if ext not in PHP_EXTS:
                continue
            rel = os.path.join(rel_dir, fname)
            if is_excluded(rel, EXCLUDE_DIRS):
                continue

            abs_path = os.path.join(dirpath, fname)
            checked += 1
            res = scan_file(abs_path, root)
            if res:
                findings.append(res)

    if args.json:
        print(json.dumps(
            {"root": root, "checked": checked, "findings": findings},
            indent=2,
        ))
        sys.exit(0)

    if not args.quiet:
        print(f"Scan root  : {root}")
        print(f"File dicek : {checked}")
        print("-" * 70)

    if not findings:
        if not args.quiet:
            print("Tidak ada temuan.")
        sys.exit(0)

    summary = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        worst = "low"
        for issue in f["issues"]:
            summary[issue["severity"]] += 1
            if issue["severity"] == "high" or (issue["severity"] == "medium" and worst == "low"):
                worst = issue["severity"]
        print(f"[{worst}] {f['file']} ({f['size']} B)")
        for issue in f["issues"]:
            print(f"    - ({issue['severity']}) {issue['detail']}")
        print()

    print("-" * 70)
    print(f"Ringkasan: high={summary['high']} medium={summary['medium']} low={summary['low']}")
    print("Catatan: keparahan tinggi BUKAN pasti malicious. Verifikasi manual diperlukan.")


if __name__ == "__main__":
    main()
