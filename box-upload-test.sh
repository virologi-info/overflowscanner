#!/bin/bash
# box-upload-test.sh
# Skrip uji file upload Box (interaktif, file INERT).
# Token dibaca dari file token.txt (AMAN, tidak tampil di shell history).
#
# Pemakaian:
#   ./box-upload-test.sh <ENDPOINT> [NAMA_FILE] 
#
#   <ENDPOINT>  : endpoint upload in-scope, mis. https://upload.box.com/api/2.0/files/content
#   [NAMA_FILE] : opsional, nama file di test-files/. Jika kosong, uji SEMUA file.
#
# Contoh:
#   ./box-upload-test.sh 'https://upload.box.com/api/2.0/files/content' test.svg
#   ./box-upload-test.sh 'https://upload.box.com/api/2.0/files/content'

set -u
ENDPOINT="${1:-}"
ONLY="${2:-}"
DIR="$(dirname "$0")/test-files"
TOKEN_FILE="$(dirname "$0")/token.txt"

if [ -z "$ENDPOINT" ]; then
    echo "Penggunaan: $0 <ENDPOINT> [NAMA_FILE]"
    echo "Contoh:    $0 'https://upload.box.com/api/2.0/files/content' test.svg"
    exit 2
fi

if [ ! -f "$TOKEN_FILE" ]; then
    echo "File token.txt tidak ditemukan. Buat dulu:"
    echo "  echo 'TOKEN_ANDA' > token.txt"
    exit 2
fi
TOKEN="$(cat "$TOKEN_FILE" | tr -d '[:space:]')"

if [ ! -d "$DIR" ]; then
    echo "Folder test-files tidak ditemukan: $DIR"
    exit 2
fi

# Pilih file yang akan diuji
if [ -n "$ONLY" ]; then
    FILES=("$DIR/$ONLY")
    if [ ! -f "$FILES" ]; then
        echo "File tidak ditemukan di test-files: $ONLY"
        exit 2
    fi
else
    FILES=("$DIR"/*)
fi

echo "=============================================="
echo "Target upload : $ENDPOINT"
echo "Jumlah file   : ${#FILES[@]}"
echo "=============================================="

for f in "${FILES[@]}"; do
    [ -f "$f" ] || continue
    name="$(basename "$f")"
    echo ""
    echo "--- Upload: $name ---"
    curl -s -w "\n[HTTP %{http_code}]\n" \
        -H "Authorization: Bearer $TOKEN" \
        -F "attributes={\"name\":\"$name\",\"parent\":{\"id\":\"0\"}}" \
        -F "file=@$f;type=application/octet-stream" \
        "$ENDPOINT" \
        | head -c 1500
    echo ""
done

echo ""
echo "Selesai. Catat kode HTTP & body respons tiap file."
echo "Langkah berikutnya: akses kembali file dan cek Content-Type-nya."
