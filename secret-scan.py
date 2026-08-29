#!/usr/bin/env python3
"""
Defensive secret scanner for files/directories and staged Git content.

High-confidence findings return exit code 1 so the tool can be used as a
pre-commit gate. Staged mode reads blobs from the Git index, not the working
tree, avoiding false results when staged and unstaged content differ.
"""

import argparse
import json
import os
import re
import subprocess
import sys

PATTERNS = [
    ("AWS Access Key", r"\bAKIA[0-9A-Z]{16}\b", "high"),
    ("AWS Secret", r"(?i)aws.{0,20}['\"][0-9A-Za-z/+]{40}['\"]", "high"),
    ("Google API Key", r"\bAIza[0-9A-Za-z\-_]{35}\b", "high"),
    ("GitHub Token", r"\bgh[pousr]_[0-9A-Za-z]{36,255}\b", "high"),
    ("Slack Token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b", "high"),
    ("Slack Webhook", r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+", "high"),
    ("Stripe Secret Key", r"\bsk_live_[0-9A-Za-z]{24,}\b", "high"),
    ("JWT", r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b", "high"),
    ("Bearer Token", r"(?i)\bbearer\s+[0-9A-Za-z\-._~+/]+=*", "medium"),
    ("Private Key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "high"),
    ("SendGrid", r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b", "high"),
    ("Twilio API", r"\bSK[0-9a-fA-F]{32}\b", "high"),
    ("Azure Storage", r"(?i)\bAccountKey\s*[=:]\s*[0-9A-Za-z+/=]{60,}", "high"),
    ("GCP Service Account", r'"type"\s*:\s*"service_account"', "high"),
    ("MySQL URI", r"mysql://[^\s'\"$:@/]+:[^\s'\"$@]+@", "high"),
    ("PostgreSQL URI", r"postgres(?:ql)?://[^\s'\"$:@/]+:[^\s'\"$@]+@", "high"),
    ("MongoDB URI", r"mongodb(?:\+srv)?://[^\s'\"$:@/]+:[^\s'\"$@]+@", "high"),
    ("Redis URI", r"redis://[^\s'\"$:@/]*:[^\s'\"$@]*@", "medium"),
    (
        "Generic Password Assign",
        r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]",
        "medium",
    ),
]

COMPILED_PATTERNS = [(name, re.compile(regex), level) for name, regex, level in PATTERNS]

SKIP_EXTS = {
    ".apk", ".dmg", ".exe", ".zip", ".jar", ".png", ".jpg", ".jpeg", ".gif",
    ".pdf", ".ico", ".woff", ".woff2", ".ttf", ".so", ".dll",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build"}
MAX_FILE_SIZE = 5 * 1024 * 1024


def mask(value, keep=6):
    value = value.replace("\n", "\\n")
    if len(value) <= keep * 2:
        return value[:2] + "..." if len(value) > 2 else "***"
    return value[:keep] + "..." + value[-4:]


def scan_text(text, filename):
    findings = []
    seen = set()
    for name, regex, level in COMPILED_PATTERNS:
        for match in regex.finditer(text):
            key = (name, match.start())
            if key in seen:
                continue
            seen.add(key)
            line = text.count("\n", 0, match.start()) + 1
            findings.append({
                "file": filename,
                "line": line,
                "pattern": name,
                "level": level,
                "match": mask(match.group(0)),
            })
    return findings


def should_skip(path):
    ext = os.path.splitext(path)[1].lower()
    return ext in SKIP_EXTS


def scan_file(path):
    try:
        if should_skip(path) or os.path.getsize(path) > MAX_FILE_SIZE:
            return []
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            return scan_text(handle.read(), path)
    except OSError:
        return []


def scan_dir(root):
    findings = []
    for current, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            findings.extend(scan_file(os.path.join(current, name)))
    return findings


def _git(repo_dir, *args):
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
    )


def staged_files(repo_dir):
    proc = _git(repo_dir, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    if proc.returncode != 0:
        return []
    return [name for name in proc.stdout.split("\0") if name]


def staged_blob(repo_dir, path):
    """Read exactly what is staged in the index, not the working-tree file."""
    proc = _git(repo_dir, "show", f":{path}")
    if proc.returncode != 0:
        return None
    return proc.stdout


def scan_git(repo_dir):
    findings = []
    for path in staged_files(repo_dir):
        if should_skip(path):
            continue
        text = staged_blob(repo_dir, path)
        if text is None or len(text.encode("utf-8", "ignore")) > MAX_FILE_SIZE:
            continue
        findings.extend(scan_text(text, path))
    return findings


def print_findings(findings):
    if not findings:
        print("Tidak ada secret ditemukan.")
        return 0

    high = 0
    by_file = {}
    for finding in findings:
        by_file.setdefault(finding["file"], []).append(finding)

    for path, items in by_file.items():
        print(f"\n[{path}]")
        for item in items:
            if item["level"] == "high":
                high += 1
            symbol = "!" if item["level"] == "high" else "~"
            print(
                f"  [{symbol}] L{item['line']} {item['pattern']} "
                f"({item['level']}): {item['match']}"
            )

    print(f"\nTotal temuan: {len(findings)} (high: {high})")
    print("Jika secret nyata pernah ter-push, revoke/rotate credential tersebut.")
    return 1 if high else 0


def main():
    parser = argparse.ArgumentParser(description="Secret scanner (defensive/pre-commit)")
    parser.add_argument("paths", nargs="*", help="file/folder")
    parser.add_argument("--git", metavar="DIR", help="scan exact staged Git blobs")
    parser.add_argument("--report", metavar="FILE", help="save JSON report")
    args = parser.parse_args()

    findings = []
    if args.git:
        findings = scan_git(args.git)
        print(f"[git] memindai staged index di {args.git}")
    else:
        for path in args.paths:
            if os.path.isdir(path):
                findings.extend(scan_dir(path))
            elif os.path.isfile(path):
                findings.extend(scan_file(path))

    exit_code = print_findings(findings)

    if args.report:
        with open(args.report, "w", encoding="utf-8") as handle:
            json.dump(findings, handle, indent=2, ensure_ascii=False)
        print(f"Laporan disimpan: {args.report}")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
