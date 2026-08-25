#!/usr/bin/env python3
"""
desync-scan.py — Alat PERTAHANAN: mendeteksi potensi HTTP Request Smuggling /
Desync (CL.TE, TE.CL, TE.TE, CL.CL) pada konfigurasi frontend-backend.
Berdasarkan tren riset Black Hat / DEF CON 2026 (HTTP desync).

Alat ini MENGANALISIS konfigurasi/permintaan (offline / analisis header),
BUKAN mengirim serangan ke target. Mendeteksi indikator kerentanan:
  - Ketidakcocokan Content-Length vs Transfer-Encoding
  - Transfer-Encoding ganda / nilai ambigu
  - Header CL ganda dengan nilai beda
  - Kombinasi CL+TE yang tak konsisten (pola smuggling klasik)

Pemakaian:
    python3 desync-scan.py <file_request.txt> [file ...]
    python3 desync-scan.py --config <reverse_proxy_conf>
    python3 desync-scan.py --report out.json <file>
"""

import os
import re
import sys
import json
import argparse

TE_VARIANTS = {
    "identity", "chunked", "compress", "deflate", "gzip", "trailers",
}


def analyze_request(raw):
    """Analisis satu permintaan HTTP mentah untuk indikator desync."""
    res = {"issues": [], "cl_values": [], "te_present": False, "te_values": []}
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "ignore")
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = raw.split("\n")
    if not lines:
        return res
    method_line = lines[0]
    headers = []
    for ln in lines[1:]:
        if not ln.strip():
            break
        headers.append(ln)
    if not method_line.startswith(("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")):
        res["issues"].append("bukan baris request HTTP valid")
        return res

    cl = []
    te = []
    for h in headers:
        name, _, value = h.partition(":")
        name = name.strip().lower()
        value = value.strip()
        if name == "content-length":
            cl.append(value)
        elif name == "transfer-encoding":
            te.append(value)

    res["cl_values"] = cl
    res["te_present"] = bool(te)
    res["te_values"] = te

    # CL.CL — dua Content-Length berbeda
    if len(cl) >= 2 and len(set(v for v in cl)) > 1:
        res["issues"].append(f"CL.CL: Content-Length ganda beda: {cl} (ambigu)")
    # CL.TE — CL ada & TE ada (frontend pakai CL, backend TE = smuggling)
    if cl and te:
        res["issues"].append(f"CL.TE: Content-Length ({cl}) + Transfer-Encoding ({te}) hadir bersamaan")
    # TE.CL
    if te and cl:
        res["issues"].append("TE.CL: kombinasi TE+CL (frontend TE, backend CL)")
    # Transfer-Encoding ambigu / nilai aneh
    for tv in te:
        tokens = [t.strip().lower() for t in tv.split(",")]
        if any(t not in TE_VARIANTS for t in tokens if t):
            res["issues"].append(f"Transfer-Encoding nilai tak dikenal/ambigu: {tv}")
        if len([t for t in tokens if t == "chunked"]) > 1:
            res["issues"].append("Transfer-Encoding chunked ganda (TE.TE)")
    return res


def analyze_proxy_config(path):
    """Analisis konfigurasi reverse proxy utk indikator desync."""
    res = {"file": path, "issues": [], "mode": "?"}
    try:
        content = open(path, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return res
    low = content.lower()
    # nginx: chunked_transfer_encoding, proxy_http_version
    if "nginx" in low or "server_name" in low:
        res["mode"] = "nginx"
        if re.search(r"chunked_transfer_encoding\s+off", low):
            res["issues"].append("nginx: chunked_transfer_encoding off (potensi TE.CL)")
    elif "apache" in low or "<virtualhost" in low:
        res["mode"] = "apache"
        if re.search(r"rewriteengine", low) and re.search(r"proxy", low):
            res["issues"].append("apache: proxy + rewrite (tinjau untuk desync)")
    elif "listen 80" in low or "proxy_pass" in low:
        res["mode"] = "generic-proxy"
        if "proxy_http_version 1.1" in low and "chunked" in low:
            res["issues"].append("proxy http/1.1 + chunked (tinjau TE handling)")
    return res


def main():
    ap = argparse.ArgumentParser(description="Detektor HTTP request smuggling/desync (defensive)")
    ap.add_argument("paths", nargs="*", help="file request HTTP mentah")
    ap.add_argument("--config", metavar="FILE", help="analisis konfigurasi reverse proxy")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil ke JSON")
    args = ap.parse_args()

    reports = []
    total = 0

    if args.config:
        r = analyze_proxy_config(args.config)
        reports.append(r)
        total += len(r["issues"])
        print(f"[{os.path.basename(args.config)}] ({r['mode']}) isu: {len(r['issues'])}")
        for i in r["issues"]:
            print(f"  [!] {i}")

    for p in (args.paths or []):
        raw = open(p, "rb").read()
        r = analyze_request(raw)
        reports.append({"file": p, **r})
        total += len(r["issues"])
        print(f"[{os.path.basename(p)}] CL={r['cl_values']} TE={r['te_values']} isu: {len(r['issues'])}")
        for i in r["issues"]:
            print(f"  [!] {i}")

    print(f"\n{'='*60}\nTotal indikator: {total}")
    print("Catatan: hasil analisis header/konfigurasi (indikasi). Bukan konfirmasi —")
    print("perlu uji pada target yang diizinkan (lab/bug bounty in-scope).")
    if args.report:
        with open(args.report, "w") as f:
            json.dump(reports, f, indent=2)
        print(f"Laporan disimpan: {args.report}")


if __name__ == "__main__":
    main()
