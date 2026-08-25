#!/bin/bash
# box-validate-token.sh
# Validasi developer token Box terhadap akun Anda SENDIRI (GET /users/me).
# Ini TIDAK menyentuh endpoint upload — hanya memastikan token valid.
#
# Pemakaian:
#   ./box-validate-token.sh <TOKEN>
# atau pakai token dari file (lebih aman, token tak tampil di shell history):
#   ./box-validate-token.sh "$(cat token.txt)"

TOKEN="${1:-}"

if [ -z "$TOKEN" ]; then
    echo "Penggunaan: $0 <TOKEN>"
    echo "  contoh aman: ./box-validate-token.sh \"\$(cat token.txt)\""
    exit 2
fi

echo "Mengecek token terhadap api.box.com/2.0/users/me ..."
echo ""

curl -s -w "\n\n[HTTP %{http_code}]\n" \
    -H "Authorization: Bearer $TOKEN" \
    "https://api.box.com/2.0/users/me" | head -c 1200

echo ""
echo ""
echo "Jika muncul [HTTP 200] + data akun Anda (name, login) -> token VALID."
echo "Jika [HTTP 401] -> token invalid/kadaluarsa."
echo "Jika [HTTP 403] -> token valid tapi tidak berwenang (cek scope aplikasi)."
