#!/usr/bin/env python3
"""
Offline HTTP desync/request-smuggling indicator analyzer.

This tool does not send attack traffic. It parses raw HTTP/1 requests and
reverse-proxy configuration snippets. A single raw request cannot prove
CL.TE versus TE.CL because that classification depends on disagreement between
two HTTP parsers; therefore CL+TE is reported as an ambiguity, not two confirmed
vulnerability classes.
"""

import argparse
import json
import os
import re
import sys

KNOWN_TE = {"identity", "chunked", "compress", "deflate", "gzip", "trailers"}
METHOD_RE = re.compile(r"^[A-Z]+[ \t]+\S+[ \t]+HTTP/1\.[01]$")


def parse_headers(raw):
    if isinstance(raw, bytes):
        raw = raw.decode("iso-8859-1", "replace")
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if not lines:
        return None, []

    request_line = lines[0].strip()
    headers = []
    current = None

    for line in lines[1:]:
        if line == "":
            break

        if line[:1] in (" ", "\t") and current is not None:
            headers[-1] = (headers[-1][0], headers[-1][1] + " " + line.strip())
            continue

        if ":" not in line:
            headers.append(("", line))
            current = len(headers) - 1
            continue

        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
        current = len(headers) - 1

    return request_line, headers


def analyze_request(raw):
    result = {
        "issues": [],
        "cl_values": [],
        "te_values": [],
        "te_present": False,
        "classification": "no-obvious-desync-indicator",
    }

    request_line, headers = parse_headers(raw)
    if not request_line or not METHOD_RE.match(request_line):
        result["issues"].append("request-line HTTP/1.x tidak valid atau tidak dikenali")
        result["classification"] = "invalid-request"
        return result

    malformed_headers = [value for name, value in headers if not name]
    if malformed_headers:
        result["issues"].append("header tanpa ':' terdeteksi; parser dapat berbeda")

    cl = []
    te = []
    for name, value in headers:
        lower = name.lower()
        if lower == "content-length":
            cl.append(value)
        elif lower == "transfer-encoding":
            te.append(value)

    result["cl_values"] = cl
    result["te_values"] = te
    result["te_present"] = bool(te)

    if cl:
        invalid_cl = [value for value in cl if not re.fullmatch(r"\d+", value)]
        if invalid_cl:
            result["issues"].append(f"Content-Length non-numerik/ambigu: {invalid_cl}")

    if len(cl) > 1:
        if len(set(cl)) > 1:
            result["issues"].append(f"CL.CL ambiguity: Content-Length berbeda: {cl}")
        else:
            result["issues"].append(f"Content-Length duplikat identik: {cl}")

    te_tokens = []
    for value in te:
        tokens = [token.strip().lower() for token in value.split(",") if token.strip()]
        te_tokens.extend(tokens)
        unknown = [token for token in tokens if token not in KNOWN_TE]
        if unknown:
            result["issues"].append(
                f"Transfer-Encoding token tidak dikenal/ambigu: {unknown}"
            )

    if len(te) > 1:
        result["issues"].append(f"Transfer-Encoding header ganda: {te}")
    if te_tokens.count("chunked") > 1:
        result["issues"].append("Transfer-Encoding 'chunked' muncul lebih dari sekali")
    if te_tokens and te_tokens[-1] != "chunked":
        result["issues"].append(
            "Transfer-Encoding terakhir bukan 'chunked'; interpretasi antar parser perlu ditinjau"
        )

    if cl and te:
        result["issues"].append(
            "CL+TE ambiguity: Content-Length dan Transfer-Encoding hadir bersamaan. "
            "Tidak dapat mengklasifikasikan CL.TE atau TE.CL tanpa membandingkan "
            "perilaku frontend dan backend."
        )

    if cl and te:
        result["classification"] = "cl-te-ambiguity"
    elif len(cl) > 1 and len(set(cl)) > 1:
        result["classification"] = "cl-cl-ambiguity"
    elif len(te) > 1 or te_tokens.count("chunked") > 1:
        result["classification"] = "te-ambiguity"
    elif result["issues"]:
        result["classification"] = "needs-review"

    return result


def analyze_proxy_config(path):
    result = {"file": path, "issues": [], "mode": "unknown"}
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            content = handle.read()
    except OSError as exc:
        result["issues"].append(f"tidak dapat membaca file: {exc}")
        return result

    low = content.lower()

    if "server_name" in low or "proxy_pass" in low:
        result["mode"] = "nginx"
        if re.search(r"proxy_http_version\s+1\.1", low):
            result["issues"].append(
                "nginx proxy HTTP/1.1 terdeteksi; pastikan normalisasi CL/TE konsisten"
            )
        if re.search(r"chunked_transfer_encoding\s+off", low):
            result["issues"].append(
                "chunked_transfer_encoding off; tinjau kesesuaian framing dengan upstream"
            )
    elif "<virtualhost" in low:
        result["mode"] = "apache"
        if "proxypass" in low or "rewriteengine" in low:
            result["issues"].append(
                "Apache proxy/rewrite terdeteksi; tinjau framing request pada setiap hop"
            )
    elif "proxy" in low:
        result["mode"] = "generic-proxy"
        result["issues"].append(
            "reverse-proxy terdeteksi; konfigurasi perlu divalidasi terhadap parser upstream"
        )

    return result


def main():
    parser = argparse.ArgumentParser(
        description="Offline HTTP request-smuggling/desync indicator analyzer"
    )
    parser.add_argument("paths", nargs="*", help="raw HTTP request files")
    parser.add_argument("--config", metavar="FILE", help="reverse-proxy config")
    parser.add_argument("--report", metavar="FILE", help="save JSON report")
    args = parser.parse_args()

    reports = []

    if args.config:
        report = analyze_proxy_config(args.config)
        reports.append(report)
        print(f"[{os.path.basename(args.config)}] mode={report['mode']}")
        for issue in report["issues"]:
            print(f"  [~] {issue}")

    for path in args.paths:
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except OSError as exc:
            report = {"file": path, "issues": [str(exc)], "classification": "read-error"}
        else:
            report = {"file": path, **analyze_request(raw)}
        reports.append(report)
        print(
            f"[{os.path.basename(path)}] "
            f"class={report.get('classification', '?')} "
            f"CL={report.get('cl_values', [])} TE={report.get('te_values', [])}"
        )
        for issue in report.get("issues", []):
            print(f"  [~] {issue}")

    total = sum(len(report.get("issues", [])) for report in reports)
    print(f"\nTotal indikator/review items: {total}")
    print("Hasil ini indikator offline, bukan konfirmasi request smuggling.")

    if args.report:
        with open(args.report, "w", encoding="utf-8") as handle:
            json.dump(reports, handle, indent=2, ensure_ascii=False)
        print(f"Laporan disimpan: {args.report}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
