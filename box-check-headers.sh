#!/bin/bash
# box-check-headers.sh
# Cek Content-Type & header saat file Box diakses kembali.
# Gunakan URL file yang muncul setelah upload (dari respons / via web).
#
# Pemakaian:
#   ./box-check-headers.sh <URL_FILE_1> <URL_FILE_2> ...
# Contoh:
#   ./box-check-headers.sh "https://app.box.com/file/12345" "https://cdn.box.com/.../file.png"

for url in "$@"; do
    echo "=============================================="
    echo "URL : $url"
    # HEAD request untuk lihat header (tanpa unduh isi)
    curl -sI -L "$url" | grep -iE "^(HTTP|Content-Type|Content-Disposition|Content-Length|X-Content-Type-Options|Cache-Control)"
    echo ""
done

echo "Ceklis:
- Content-Type sesuai file? (.svg -> image/svg+xml? .txt -> text/plain?)
- X-Content-Type-Options: nosniff ada? (kalau ada, mitigasi baik)
- Content-Disposition: inline (bisa dirender) vs attachment (paksa download)?
"
