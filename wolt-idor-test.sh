#!/bin/bash
# wolt-idor-test.sh
# Uji IDOR AMAN pada restaurant-api.wolt.com — hanya GET, hanya akun Anda
# sendiri + ID invalid (TIDAK menyentuh data user lain).
#
# Pemakaian:
#   ./wolt-idor-test.sh <TOKEN>          # token langsung
#   ./wolt-idor-test.sh "$(cat token.txt)"  # token dari file
#
# BASE URL scope: https://restaurant-api.wolt.com

set -u
TOKEN="${1:-}"
BASE="https://restaurant-api.wolt.com"

if [ -z "$TOKEN" ]; then
    echo "Penggunaan: $0 <TOKEN>   (atau: $0 \"\$(cat token.txt)\")"
    exit 2
fi

# ID user Anda (dari profil /v1/user/me) — ganti jika perlu
YOUR_ID="6a8cf34062981c85d0c8472f"
INVALID_ID="000000000000000000000000"
BADFMT_ID="12345"

echo "=============================================="
echo "Base    : $BASE"
echo "User ID : $YOUR_ID"
echo "=============================================="

# helper: jalankan GET dan tampilkan HTTP + potongan
req() {
    local path="$1"
    echo ""
    echo "--- GET $path"
    curl -s -w "\n[HTTP %{http_code}]\n" \
        -H "Authorization: Bearer $TOKEN" \
        "$BASE$path" | head -c 400
    echo ""
}

echo ""
echo "== UJI 1: /v1/user/me (kontrol — seharusnya 200, data Anda) =="
req "/v1/user/me"

echo ""
echo "== UJI 2: /v1/user/{YOUR_ID} (apakah menerima ID eksplisit?) =="
req "/v1/user/$YOUR_ID"

echo ""
echo "== UJI 3: /v1/user/{INVALID_ID} (harus 404/400/403, bukan data) =="
req "/v1/user/$INVALID_ID"

echo ""
echo "== UJI 4: /v1/user/{BADFMT_ID} (format ID tidak valid) =="
req "/v1/user/$BADFMT_ID"

echo ""
echo "=============================================="
echo "Selesai. Interpretasi:"
echo "  - UJI 2 == UJI 1 (200 + data Anda) : endpoint aman, pakai token"
echo "  - UJI 2 beda dari UJI 1           : endpoint membaca ID dari URL (cek)"
echo "  - UJI 3/4 selain 404/400/403      : perilaku tidak biasa (catat)"
echo "  - Semua 401                       : token expired, ambil yang baru"
echo "=============================================="
