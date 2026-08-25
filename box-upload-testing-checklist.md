# Matriks Uji — Content Validation pada File Upload Pipeline (Box)

Scope: upload.box.com — file ingestion, processing, storage.
Tujuan: menemukan celah *content validation* & *parsing*.
PRINSIP: gunakan file INERT (tidak berbahaya). Jangan upload malware aktual.

=====================================================================
## 0. PRASYARAT & ATURAN
=====================================================================
[ ] Nyalakan proxy (Burp Suite / mitmproxy) untuk tangkap semua request upload
[ ] Gunakan AKUN TEST pribadi (bukan akun produksi orang lain)
[ ] Baca Policy program Box: batas rate, area out-of-scope, larangan
[ ] Catat base URL & endpoint upload yang in-scope
[ ] Simpan hasil di:  (isi di sini)

=====================================================================
## 1. RECON — TEMUKAN SEMUA ENDPOINT UPLOAD
=====================================================================
[ ] Upload via web UI (seret file) -> catat request-nya
[ ] Upload via Box CLI / official SDK -> beda endpoint?
[ ] Search endpoint:
      - /api/2.0/files/content
      - /api/2.0/files/{id}/content
      - upload.box.com/api/2.0/files/content
[ ] Cek header & parameter: filename, size, content-type, sha1 (Box butuh checksum)
[ ] Catat: apakah validasi dilakukan client-side (JS) atau server-side

=====================================================================
## 2. VALIDASI EXTENSION vs MIME vs MAGIC BYTES
=====================================================================
Untuk tiap jenis file, uji konsistensi 3 hal ini:
    (a) extension    (b) Content-Type header    (c) magic bytes (isi file)

### Case A — mismatch extension vs isi (polyglot)
[ ] File `.txt` berisi HTML+JS -> apakah dirender? (XSS saat preview)
[ ] File `.jpg` yang isinya teks -> ditolak / diproses / error?
[ ] File `.png` dengan magic PNG + konten tambahan di akhir
[ ] File `.gif` (GIF89a) + payload setelahnya  <- polyglot klasik

### Case B — SVG (rawan XSS)
[ ] Upload `.svg` berisi <script>alert(1)</script>
[ ] Upload `.svg` berisi <foreignObject>/<image xlink:href>
[ ] Apakah SVG di-preview sebagai image atau dirender sebagai HTML?

### Case C — HTML/JS diizinkan?
[ ] Upload `.html` langsung -> apakah Content-Type saat akses jadi text/html?
[ ] Upload `.htm`, `.xhtml`
[ ] Upload file berisi <script> dengan extension gambar

### Case D — bypass extension blacklist/whitelist
[ ] Double extension: shell.jpg.php, file.php.jpg
[ ] Null byte lama: file.php%00.png (mungkin tidak berlaku modern)
[ ] Case-sensitivity: file.PHP, file.PhP, file.Php
[ ] Trailing space/dot: file.php. , file.php (spasi)
[ ] Unicode/homoglyph: file.php\u200B (zero-width)
[ ] Extension tidak biasa: .phtml, .php3, .php5, .php7, .inc, .phar

=====================================================================
## 3. PARSING & PROCESSING
=====================================================================
### Malformed / fuzzing ringan (jaga agar tidak menyerang server)
[ ] File 0-byte
[ ] File 1 byte (header saja)
[ ] File ukuran sangat besar (lewati limit) -> error verbose / info disclosure?
[ ] File truncated di tengah (header valid, data tidak lengkap)
[ ] File dengan extra byte di akhir (trailing data)
[ ] File sangat banyak entri (zip bomb KOMPRESSI MINIMAL, ukuran wajar)
      -> HATI-HATI: jangan kirim zip bomb sungguhan ke server nyata
[ ] Nama file panjang (>255 char), nama file aneh, karakter khusus
[ ] Nama file dengan path traversal: ../..%2f..%2fetc/..

### Parsing metadata
[ ] Exif/meta gambar berisi teks panjang -> error?
[ ] File dengan komentar berisi HTML
[ ] File audio/video dengan cover art mencurigakan

=====================================================================
## 4. STORAGE & RETRIEVAL
=====================================================================
[ ] Cek header saat file diakses kembali:
      Content-Type, Content-Disposition (inline vs attachment)
[ ] Apakah file disajikan dari domain/URL yang sama? (cdn vs origin)
[ ] Apakah ada signed URL / presigned? Cek parameter & masa berlaku
[ ] Path traversal di nama file saat disimpan -> akses file lain
[ ] Caching: file yang sama bisa diakses via URL lain?

=====================================================================
## 5. VALIDASI IMPACT (bug vs false positive)
=====================================================================
Untuk tiap temuan, jawab:
  [ ] Bisa direproduksi? (langkah jelas & konsisten)
  [ ] Apa impact nyata? (XSS di konteks mana, IDOR, info disclosure, dll)
  [ ] Siapa korban? (user lain vs diri sendiri)
  [ ] Butuh interaksi user lain? (stored vs reflected)
  [ ] Apakah di luar scope? (cek domain/IP)

### Skenario impact yang KERAS (layak report):
  - Stored XSS yang dieksekusi saat user lain preview file
  - File diizinkan upload tapi disajikan sebagai executable/HTML
  - Bypass deteksi malware (tapi JANGAN kirim malware nyata — bukti konseptual)
  - Path traversal memungkinkan baca file sistem
  - Info disclosure via error parsing yang verbose

=====================================================================
## 6. LAPORAN (format singkat yang baik)
=====================================================================
Judul: [Kelas] [Fungsi] — deskripsi singkat
  Contoh: [Stored XSS] File preview — SVG injection
Konten:
  1. Ringkasan & impact
  2. Langkah reproduksi (step by step, lengkap)
  3. Bukti (screenshot, URL, request/response, PoC)
  4. Fix suggestion

=====================================================================
Ceklis selesai saat: SEMUA case sudah diuji & tercatat hasilnya (termasuk
"tidak rentan" — itu info penting untuk report yang jujur).
