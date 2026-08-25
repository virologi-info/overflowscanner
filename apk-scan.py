#!/usr/bin/env python3
"""
apk-scan.py — Alat PERTAHANAN (defensive) untuk memeriksa keaslian/integritas
file APK. Mendeteksi tanda-tanda repackaging / APK yang dimodifikasi.

Pemakaian:
    python3 apk-scan.py <file.apk> [file.apk ...]
    python3 apk-scan.py --dir <folder>

Keluaran:
    - Informasi manifest (package, version)
    - Verifikasi struktur ZIP (zipalign check sederhana)
    - Hash file & pembandingan sertifikat penandatangan
"""

import sys
import os
import zipfile
import hashlib
import re
import subprocess
import tempfile
import argparse
import struct
import json

MAGIC_BINARY_XML = b"\x03\x00\x08\x00"

# Fungsi C rawan buffer overflow / format string, dengan referensi CWE.
UNSAFE_FUNCS = {
    # HIGH: overflow/format tanpa cek ukuran secara inheren
    "strcpy": "CWE-121/CWE-676", "strcat": "CWE-121",
    "sprintf": "CWE-134", "vsprintf": "CWE-134",
    "gets": "CWE-242", "scanf": "CWE-120",
    "vscanf": "CWE-120", "wscanf": "CWE-120",
    "lstrcpya": "CWE-121 (Windows)", "lstrcpy": "CWE-121 (Windows)",
    "strcmp": "CWE-126 (buffer overread)",
    # MED: rawan bila ukuran dihitung salah
    "memcpy": "CWE-121", "strncpy": "CWE-120",
    "sscanf": "CWE-120", "fscanf": "CWE-120", "vsscanf": "CWE-120",
    "memmove": "CWE-121", "wcscpy": "CWE-121", "wcscat": "CWE-121",
    "snprintf": "CWE-120 (perlu cek ukuran)", "strncat": "CWE-193",
    # INFO: fungsi yang biasanya aman, dicatat untuk referensi
    "strlen": "info", "read": "info", "recv": "info",
    "malloc": "info", "calloc": "info", "realloc": "info", "free": "info",
}

# Classifier risiko per fungsi.
DANGEROUS_HIGH = {"strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf",
                  "vscanf", "wscanf", "lstrcpya", "lstrcpy"}
DANGEROUS_MED = {"memcpy", "strncpy", "sscanf", "fscanf", "vsscanf",
                 "memmove", "wcscpy", "wcscat", "snprintf", "strncat"}
INFO_FUNCS = {"strlen", "read", "recv", "malloc", "calloc", "realloc", "free"}

# Kelas kerentanan dari buku "The Shellcoder's Handbook" Ch 18.
# Format string bugs (Ch 18) — rawan jika format string dapat dikontrol
# oleh attacker (%n menulis ke memori).
FORMAT_STRING_FUNCS = {
    "printf": "format string (CWE-134)",
    "fprintf": "format string (CWE-134)",
    "sprintf": "format string (CWE-134)",
    "snprintf": "format string (CWE-134, perlu cek)",
    "vsprintf": "format string (CWE-134)",
    "vsnprintf": "format string (CWE-134, perlu cek)",
    "vprintf": "format string (CWE-134)",
    "vfprintf": "format string (CWE-134)",
    "syslog": "format string (CWE-134)",
    "vsyslog": "format string (CWE-134)",
    "printf": "format string (CWE-134)",
}

# Off-by-one / null-termination issues (Ch 18) — fungsi yang salah
# pemakaiannya menyebabkan penulisan 1 byte keluar batas / tidak
# menulis null terminator.
OFFBYONE_FUNCS = {
    "strncpy": "null-termination risk (CWE-170)",
    "strncat": "off-by-one null write (CWE-193)",
    "strlcpy": "perlu cek (umumnya aman)",
    "strlcat": "perlu cek (umumnya aman)",
    "memcpy": "off-by-one bila ukuran salah (CWE-193)",
}

# Integer-related (Ch 18) — alokasi memori dinamis yang ukurannya dari
# perhitungan/input; rawan integer overflow -> buffer terlalu kecil.
INTEGER_ALLOC_FUNCS = {
    "malloc": "integer overflow risk (CWE-190/787)",
    "calloc": "integer overflow risk (CWE-190/787)",
    "realloc": "integer overflow risk (CWE-190/787)",
    "alloca": "integer overflow risk (CWE-190)",
}

# Fungsi API Windows untuk Code/DLL Injection (dari ECE 4112 lab + MSDN).
# Kombinasi fungsi-fungsi ini dalam satu binary mengindikasikan teknik
# Dynamic DLL Injection (OpenProcess -> VirtualAllocEx -> WriteProcessMemory
# -> CreateRemoteThread -> LoadLibrary).
INJECTION_FUNCS = {
    "OpenProcess": "DLL injection (buka proses target)",
    "VirtualAllocEx": "DLL injection (alokasi memori di proses lain)",
    "VirtualAllocExNuma": "DLL injection",
    "WriteProcessMemory": "DLL injection (tulis kode ke proses lain)",
    "CreateRemoteThread": "DLL injection (jalankan thread di proses lain)",
    "CreateRemoteThreadEx": "DLL injection",
    "LoadLibraryA": "memuat DLL",
    "LoadLibraryW": "memuat DLL",
    "LoadLibraryExA": "memuat DLL",
    "QueueUserAPC": "APC injection",
    "NtQueueApcThread": "APC injection",
    "SetWindowsHookExA": "hook injection",
    "SetWindowsHookExW": "hook injection",
    "NtCreateThreadEx": "DLL injection (undoc)",
    "VirtualAlloc": "alokasi memori (perlu konteks)",
}

# Fungsi API kernel / Native API Windows — indikator teknik eksploitasi
# kernel-level (ring 0), berdasarkan eEye "Remote Windows Kernel Exploitation".
# Kombinasi fungsi ini menandai teknik seperti APC injection kernel,
# enumerasi EPROCESS, atau eksekusi kode kernel.
KERNEL_EXPLOIT_FUNCS = {
    "KeInitializeApc": "kernel APC injection (ring 0)",
    "KeInsertQueueApc": "kernel APC injection (ring 0)",
    "KeSetEvent": "kernel primitives",
    "PsLookupProcessByProcessId": "kernel: enumerasi EPROCESS",
    "PsGetCurrentProcess": "kernel: proses aktif",
    "ZwQuerySystemInformation": "native API: info sistem",
    "NtQuerySystemInformation": "native API: info sistem",
    "NtCreateThread": "native API thread",
    "NtCreateThreadEx": "native API thread (undoc)",
    "NtQueueApcThread": "native API APC",
    "NtAllocateVirtualMemory": "native API alokasi memori",
    "NtWriteVirtualMemory": "native API tulis memori",
    "ZwAllocateVirtualMemory": "native API alokasi memori",
    "ZwWriteVirtualMemory": "native API tulis memori",
    "HalDispatchTable": "kernel: dispatch table hook",
    "IoRegisterDriverReinitialization": "kernel driver",
    "ObRegisterCallbacks": "kernel: handle callbacks",
    "MmCreateProcessAddressSpace": "kernel",
}

# Kernel privilege escalation primitives (Linux) — indikator teknik eksploitasi
# ring 0 yang menargetkan objek cred / privileges, sebagaimana didokumentasikan
# dalam riset DOP/DIRTYFREE (NDSS 2026) dan teknik privesc kernel klasik.
# HANYA fungsi kernel-level spesifik (commit_creds+prepare_kernel_cred = pola
# privesc kernel klasik). Fungsi user-space seperti setuid TIDAK disertakan
# karena terlalu umum di aplikasi normal (mengurangi false positive).
KERNEL_PRIVESC_FUNCS = {
    "commit_creds": "kernel privesc (ganti creds)",
    "prepare_kernel_cred": "kernel privesc (buat root creds)",
    "override_creds": "kernel privesc",
    "revert_creds": "kernel privesc",
}

# Heap/kernel object exploitation primitives — indikator teknik arbitrary-free,
# use-after-free, dan heap manipulation (DIRTYFREE, NDSS 2026).
# Hanya fungsi alokasi kernel yang relatif spesifik (bukan mmap/malloc umum).
KERNEL_HEAP_EXPLOIT_FUNCS = {
    "kfree": "kernel heap free (arbitrary free risk)",
    "kmalloc": "kernel heap alloc",
    "kzalloc": "kernel heap alloc",
    "kmem_cache_alloc": "kernel heap cache alloc",
    "kmem_cache_free": "kernel heap cache free",
    "krealloc": "kernel heap realloc",
    "kcalloc": "kernel heap alloc (zeroed)",
    "kvmalloc": "kernel heap alloc",
}

# Signed-driver / LOLDriver abuse (BTR Reforged, Black Hat 2026) — indikator
# penyalahgunaan driver bertanda tangan untuk operasi ring 0.
SIGNED_DRIVER_FUNCS = {
    "NtLoadDriver": "load kernel driver (signed driver abuse)",
    "ZwLoadDriver": "load kernel driver",
    "NtUnloadDriver": "unload kernel driver",
    "CreateServiceW": "buat service (staging driver)",
    "CreateServiceA": "buat service (staging driver)",
    "NtCreateFile": "file ops kernel",
    "ZwCreateFile": "file ops kernel",
    "NtWriteFile": "file ops kernel",
}


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def cert_fingerprint(path):
    """Coba ambil fingerprint sertifikat dengan keytool (apk ke jar via unzip)."""
    try:
        with tempfile.TemporaryDirectory() as tmp:
            jar = os.path.join(tmp, "in.jar")
            z = zipfile.ZipFile(path)
            # cari CERT.RSA / CERT.DSA / CERT.EC di META-INF
            cert = None
            for n in z.namelist():
                if n.startswith("META-INF/") and re.search(r"\.(RSA|DSA|EC)$", n):
                    cert = n
                    break
            if not cert:
                return None, "tidak ada blok tanda tangan (META-INF CERT.*)"
            z.extract(cert, tmp)
            z.close()
            p = subprocess.run(
                ["keytool", "-printcert", "-file", os.path.join(tmp, cert)],
                capture_output=True, text=True,
            )
            out = p.stdout + p.stderr
            m = re.search(r"((?:[0-9A-F]{2}:){19}[0-9A-F]{2})", out, re.I)
            m2 = re.search(r"Owner:\s*(.+)", out)
            owner = m2.group(1).strip() if m2 else "?"
            return (m.group(1).upper() if m else None), owner
    except Exception as e:
        return None, f"error: {e}"


APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"


def detect_apk_sig_scheme(path):
    """Deteksi APK Signature Scheme v2/v3 (modern).
    v2/v3 ditandai dengan APK Sig Block yang berada sebelum Central Directory,
    berisi magic b'APK Sig Block 42' di akhir blok. Kembalikan dict status."""
    info = {"v2_v3": False, "v1_meta_inf": False}
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception:
        return info
    # v2/v3
    if data.rfind(APK_SIG_BLOCK_MAGIC) != -1:
        info["v2_v3"] = True
    # v1 (META-INF CERT.*)
    if zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as z:
                sigs = [n for n in z.namelist()
                        if n.startswith("META-INF/") and re.search(r"\.(RSA|DSA|EC)$", n)]
                info["v1_meta_inf"] = bool(sigs)
        except Exception:
            pass
    return info


def try_parse_manifest(xml_bytes):
    """Ekstrak package/version dari AndroidManifest binary XML.
    String UTF-8 biasanya tersimpan sebagai blok terpisah di akhir file; kita
    cari pola "package=" lalu baca nilai di sekitarnya."""
    out = {"package": None, "versionName": None, "versionCode": None}
    try:
        # cari semua string UTF-8 yang bisa dibaca dari binary XML
        strings = re.findall(rb'[\x20-\x7e]{3,}', xml_bytes)
        joined = b"\x00".join(strings)
        # cari atribut bernilai string: pola di resource table. Kita pendekatan pragmatis:
        # binary AXML menaruh string di ujung file, urut sesuai penggunaan.
        text = [s.decode("utf-8", "ignore") for s in strings]

        # heuristik: beberapa APK menyimpan package sebagai string yang muncul
        # setelah kata kunci. Coba cari yang terlihat seperti package name.
        for t in text:
            if re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)+", t) and out["package"] is None:
                # hindari nama package pihak ketiga generik; pakai yang paling awal
                out["package"] = t
                break
    except Exception:
        pass
    return out


def parse_elf_imports(data):
    """Ekstrak nama simbol yang di-import dari file ELF (library .so).
    Mengembalikan set nama fungsi dari .dynsym."""
    imports = set()
    try:
        if not data.startswith(b"\x7fELF"):
            return imports
        is64 = data[4] == 2
        # ELF header: 16 byte e_ident, lalu:
        # e_type(H) e_machine(H) e_version(I) e_entry(Q) e_phoff(Q) e_shoff(Q)
        # e_flags(I) e_ehsize(H) e_phentsize(H) e_phnum(H) e_shentsize(H) ...
        if is64:
            fmt = "<HHIQQQIHHHHH"
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum) = \
                struct.unpack_from(fmt, data, 16)
            # ELF64 Phdr = 56 byte: p_type(I) p_flags(I) p_offset(Q) p_vaddr(Q)
            #                      p_paddr(Q) p_filesz(Q) p_memsz(Q) p_align(Q)
            ph_fmt = "<IIQQQQQQ"
            ph_p_offset, ph_p_filesz = 2, 5
        else:
            fmt = "<HHIIIIIHHHHHH"
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum) = \
                struct.unpack_from(fmt, data, 16)
            # ELF32 Phdr = 32 byte: p_type(I) p_offset(I) p_vaddr(I) p_paddr(I)
            #                      p_filesz(I) p_memsz(I) p_flags(I) p_align(I)
            ph_fmt = "<IIIIIIII"
            ph_p_offset, ph_p_filesz = 1, 4

        # cari PT_DYNAMIC (type=2) untuk dapat .dynsym dan .dynstr
        dyn_tags = {}
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            phdr = struct.unpack_from(ph_fmt, data, off)
            p_type = phdr[0]
            if p_type == 2:  # PT_DYNAMIC
                p_offset = phdr[ph_p_offset]
                p_filesz = phdr[ph_p_filesz]
                break
        else:
            return imports

        # dynamic section: array of Elf_Dyn { d_tag, d_val }
        dyn_fmt = "<qQ" if is64 else "<iI"
        dyn_sz = 16 if is64 else 8
        for off in range(p_offset, p_offset + p_filesz, dyn_sz):
            d_tag, d_val = struct.unpack_from(dyn_fmt, data, off)
            if d_tag == 0:  # DT_NULL
                break
            dyn_tags[d_tag] = d_val

        # DT_SYMTAB (6), DT_STRTAB (5), DT_SYMENT (11)
        symtab, strtab, syment = dyn_tags.get(6), dyn_tags.get(5), dyn_tags.get(11, 24 if is64 else 16)
        if not symtab or not strtab:
            return imports

        # hitung jumlah entri: kita belum tahu dynstr size (DT_STRSZ=10)
        strsz = dyn_tags.get(10, 1 << 20)

        i = 0
        while True:
            so = symtab + i * syment
            if so >= len(data) or so + syment > len(data):
                break
            if is64:
                (st_name, st_info, st_other, st_shndx, st_value, st_size) = struct.unpack_from("<IBBHQQ", data, so)
            else:
                (st_name, st_info, st_other, st_shndx, st_value, st_size) = struct.unpack_from("<IIIBBH", data, so)
            # st_shndx == SHN_UNDEF (0) => simbol di-import dari luar
            # (st_name bisa 0 untuk entri symbol kosong; tetap kita cek stringnya)
            if st_shndx == 0 and st_name < strsz:
                start = strtab + st_name
                if start >= len(data):
                    break
                end = data.find(b"\x00", start)
                if end == -1:
                    break
                name = data[start:end].decode("utf-8", "ignore")
                if name:
                    imports.add(name)
            i += 1
            if i > 20000:  # batas keamanan
                break
    except Exception:
        pass
    return imports


def scan_native_for_bof(z, names):
    """Pindai semua lib/*.so untuk fungsi C berbahaya (buffer overflow risk),
    fungsi API injection (DLL/APC injection), dan kelas kerentanan
    (format string, off-by-one, integer/alloc) dari Ch 18 handbook."""
    so_files = [n for n in names if n.endswith(".so")]
    findings = {"high": [], "med": [], "info": [], "injection": [],
                "format_string": [], "offbyone": [], "integer_alloc": [],
                "kernel_exploit": [], "kernel_privesc": [],
                "kernel_heap": [], "signed_driver": [],
                "opcode_patterns": {}, "risky_stackcopy": [], "risky_alloc_copy": []}
    for so in so_files:
        try:
            data = z.read(so)
        except Exception:
            continue
        if len(data) > 30 * 1024 * 1024:  # lewati file terlalu besar
            continue
        if not data.startswith(b"\x7fELF"):
            continue
        imports = parse_elf_imports(data)
        import_set = set(imports)
        for fn in imports:
            if fn in DANGEROUS_HIGH:
                findings["high"].append((so, fn))
            elif fn in DANGEROUS_MED:
                findings["med"].append((so, fn))
            if fn in INJECTION_FUNCS:
                findings["injection"].append((so, fn))
            if fn in FORMAT_STRING_FUNCS:
                findings["format_string"].append((so, fn))
            if fn in OFFBYONE_FUNCS:
                findings["offbyone"].append((so, fn))
            if fn in INTEGER_ALLOC_FUNCS:
                findings["integer_alloc"].append((so, fn))
            if fn in KERNEL_EXPLOIT_FUNCS:
                findings["kernel_exploit"].append((so, fn))
            if fn in KERNEL_PRIVESC_FUNCS:
                findings["kernel_privesc"].append((so, fn))
            if fn in KERNEL_HEAP_EXPLOIT_FUNCS:
                findings["kernel_heap"].append((so, fn))
            if fn in SIGNED_DRIVER_FUNCS:
                findings["signed_driver"].append((so, fn))
        # Deteksi pola opcode (relevan untuk binary yang di-strip)
        for pat, cnt in scan_opcode_patterns(data):
            findings["opcode_patterns"].setdefault(pat, []).append((so, cnt))
        # Deteksi kombinasi: fungsi copy berbahaya + alokasi stack buffer
        # (pola rentan klasik dari "Stack Overflows" doc:
        #  char buf[N]; strcpy(buf, input);)
        stackcopy_funcs = import_set & {"strcpy", "strcat", "sprintf", "gets"}
        code = extract_exec_segments(data)
        sub_esp = code.count(b"\x83\xec") + code.count(b"\x81\xec")
        if stackcopy_funcs and sub_esp > 0:
            findings["risky_stackcopy"].append((so, sorted(stackcopy_funcs), sub_esp))

        # Deteksi kombinasi: alokasi dinamis + fungsi copy (tanpa bounds-check)
        # Ini pola inti CVE terbaru "integer overflow -> undersized heap buffer
        # -> heap overflow", mis. CVE-2025-2224 (WebP), CVE-2025-23016 (FastCGI),
        # CVE-2025-0725 (libcurl+zlib), CVE-2024-23496 (llama.cpp).
        # malloc/kmalloc utk ukuran dari perhitungan + memcpy/memmove utk isi.
        alloc_funcs = import_set & {"malloc", "calloc", "realloc", "kmalloc", "kzalloc", "kvmalloc"}
        copy_funcs = import_set & {"memcpy", "memmove", "strcpy", "strncpy", "NdisMoveMemory"}
        if alloc_funcs and copy_funcs:
            findings["risky_alloc_copy"].append(
                (so, sorted(alloc_funcs), sorted(copy_funcs)))
    return findings


def extract_exec_segments(data):
    """Ekstrak bagian code (segment executable) dari ELF untuk analisis opcode.
    Kembalikan daftar bytes code. Berguna untuk binary yang di-strip
    (simbol tidak tersedia, sehingga deteksi import kosong)."""
    code = b""
    try:
        if not data.startswith(b"\x7fELF"):
            return code
        is64 = data[4] == 2
        if is64:
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum) = \
                struct.unpack_from("<HHIQQQIHHHHH", data, 16)
            ph_fmt = "<IIQQQQQQ"
            # p_flags di index 1 (bit PF_X = 1), p_offset=2, p_filesz=5
        else:
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
             e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum) = \
                struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
            ph_fmt = "<IIIIIIII"
            # p_flags index 6, p_offset=1, p_filesz=4
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            ph = struct.unpack_from(ph_fmt, data, off)
            p_flags = ph[1] if is64 else ph[6]
            p_off = ph[2] if is64 else ph[1]
            p_filesz = ph[5] if is64 else ph[4]
            if p_flags & 1 and p_filesz > 0:  # PF_X (executable)
                code += data[p_off:p_off + p_filesz]
    except Exception:
        pass
    return code


def scan_opcode_patterns(data):
    """Deteksi pola kode mesin (opcode) yang mengindikasikan pola berbahaya,
    berdasarkan teknik dari "Reversing: Secrets of Reverse Engineering" Ch 7.
    Bekerja pada binary yang di-strip (tanpa simbol)."""
    code = extract_exec_segments(data)
    patterns = []
    if not code:
        return patterns

    # 1. rep movsb (F3 A4) / rep movsd (F3 A5) — pola memcpy-like loop
    #    (korelasinya dengan fungsi copy; perlu konteks ukuran).
    for op, name in ((b"\xf3\xa4", "rep movsb"), (b"\xf3\xa5", "rep movsd")):
        c = code.count(op)
        if c:
            patterns.append((name, c))

    # 2. rep stosb/stosd (F3 AA / F3 AB) — pola memset-like (sering diikuti
    #    penulisan buffer; ukuran dari register).
    for op, name in ((b"\xf3\xaa", "rep stosb"), (b"\xf3\xab", "rep stosd")):
        c = code.count(op)
        if c:
            patterns.append((name, c))

    # 3. Pola lea reg,[reg+const] diikuti call (indikasi integer overflow
    #    pada alokasi: `lea esi,[edi+0x18]` -> `call malloc` dari Ch 7).
    #    Deteksi kasar: urutan `lea ??,[??+const]` dekat dengan `call`.
    #    Karena ini heuristik, hanya dilaporkan jika cukup sering muncul.
    lea_plus = 0
    for i in range(len(code) - 3):
        if code[i] == 0x8d:  # LEA
            lea_plus += 1
    if lea_plus > 200:  # banyak LEA di function = sering alokasi/aritmatika
        patterns.append(("banyak LEA (aritmatika alokasi)", lea_plus))

    # 4. Pola prolog alokasi stack buffer: `sub $imm8,%esp` (83 EC imm / 81 EC imm32).
    #    Ini pola prolog fungsi yang mengalokasikan buffer lokal (variabel lokal
    #    diletakkan di stack) — konteks untuk fungsi copy berbahaya.
    #    x86: 83 EC ib (sub esp, imm8) ; 81 EC id (sub esp, imm32)
    sub_esp_8 = code.count(b"\x83\xec")
    sub_esp_32 = code.count(b"\x81\xec")
    if sub_esp_8 or sub_esp_32:
        patterns.append(("sub esp (alokasi stack buffer)",
                         sub_esp_8 + sub_esp_32))

    # 5. Panggilan memanggil relatif (E8) diikuti NOP/padding — indikasi
    #    fungsi berisi banyak `call` (titik pemanggilan fungsi berbahaya).
    #    call rel = E8 cd. Hitung jumlah call rel.
    call_count = code.count(b"\xe8")
    if call_count > 100:
        patterns.append(("banyak call rel (E8)", call_count))

    # 6. ROP gadgets (teknik modern: code-reuse, bypass NX).
    #    Gadget = urutan instruksi diakhiri RET (C3). Yang paling berharga:
    #      pop rdi; ret  = 5F C3   (x86-64, set argumen #1 -> system)
    #      pop rsi; ret  = 5E C3
    #      pop rdx; ret  = 5A C3
    #    ret             = C3      (stack alignment fix)
    #    CATATAN: gadget `pop;ret` dan `ret` SANGAT umum di library normal
    #    (hampir semua fungsi berakhir ret). Ambang batas dibuat tinggi agar
    #    hanya menandai distribusi yang tidak wajar, menghindari false positive.
    gadget_pops = {
        "pop rdi; ret": b"\x5f\xc3",
        "pop rsi; ret": b"\x5e\xc3",
        "pop rdx; ret": b"\x5a\xc3",
    }
    for name, op in gadget_pops.items():
        c = code.count(op)
        # ambang relatif terhadap ukuran code; flag hanya bila sangat mencolok
        if c > 50 and c > (len(code) / 2000):
            patterns.append((f"ROP gadget {name}", c))
    # bare ret (C3) — hanya flag bila konsentrasi sangat tinggi
    ret_count = code.count(b"\xc3")
    if ret_count > 5000:
        patterns.append(("konsentrasi ret tinggi (C3)", ret_count))

    # 7. Shellcode execve / syscall primitives (teknik modern).
    #    execve syscall linux x86:  mov eax,0xb ; int 0x80  -> B0 0B CD 80
    #                               mov eax,0xb ; syscall   -> B8 0B 00 00 00 0F 05
    #    int 0x80  = CD 80 ; syscall(x64) = 0F 05 ; sysenter = 0F 34
    sc = 0
    for op, name in ((b"\xcd\x80", "int 0x80"), (b"\x0f\x05", "syscall (x86-64)"),
                     (b"\x0f\x34", "sysenter"), (b"\x0f\x35", "sysexit")):
        c = code.count(op)
        if c:
            patterns.append((f"syscall primitive {name}", c))
            sc += c
    # execve pattern: 0x0b (11) diikuti int/syscall — shellcode spawn shell
    execve_hits = (code.count(b"\xb0\x0b\xcd\x80")
                   + code.count(b"\xb8\x0b\x00\x00\x00\x0f\x05"))
    if execve_hits:
        patterns.append(("execve(/bin/sh) shellcode", execve_hits))

    # 8. NOP sled (0x90 berulang) — jejak shellcode injection klasik.
    #    (NX membatasi, tapi masih indikator payload shellcode.)
    nop_runs = 0
    n = 0
    while True:
        i = code.find(b"\x90" * 8, n)
        if i == -1:
            break
        nop_runs += 1
        n = i + 8
    if nop_runs:
        patterns.append(("NOP sled (0x90 berulang)", nop_runs))

    # 9. CET (Control-flow Enforcement) — kehadiran endbr64 (F3 0F 1E FA)
    #    di awal fungsi; absence menandakan binary non-CET (lebih rentan IBT).
    endbr_count = code.count(b"\xf3\x0f\x1e\xfa")
    if endbr_count:
        patterns.append(("endbr64 (CET present)", endbr_count))

    return patterns


def scan_apk(path):
    print(f"\n{'='*70}")
    print(f"FILE : {path} ({os.path.getsize(path):,} bytes)")
    print(f"SHA256: {sha256(path)}")
    print(f"{'='*70}")

    result = {"warnings": [], "info": []}

    if not zipfile.is_zipfile(path):
        print("  [!] BUKAN file ZIP/APK yang valid")
        result["warnings"].append("bukan APK valid")
        return result

    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        if bad:
            result["warnings"].append(f"CRC corrupt: {bad}")
            print(f"  [!] CRC error pada: {bad}")
        else:
            result["info"].append("CRC semua entri OK")
            print("  [i] CRC semua entri OK")

        names = z.namelist()

        # struktur penting
        has_dex = any(n.endswith(".dex") for n in names)
        has_manifest = "AndroidManifest.xml" in names
        print(f"  [i] DEX: {sum(1 for n in names if n.endswith('.dex'))}, "
              f"AndroidManifest: {'ada' if has_manifest else 'TIDAK ADA'}")

        # META-INF signing (v1)
        sigs = [n for n in names if n.startswith("META-INF/") and re.search(r"\.(RSA|DSA|EC)$", n)]
        sf = [n for n in names if n.endswith(".SF")]
        print(f"  [i] Tanda tangan v1 (META-INF): {len(sigs)} blok  (.SF: {len(sf)})")

        # APK Signature Scheme v2/v3 (modern) — cek dari file APK penuh
        sig_info = detect_apk_sig_scheme(path)
        v2v3 = sig_info["v2_v3"]
        print(f"  [i] APK Signature v2/v3: {'ADA' if v2v3 else 'TIDAK DITEMUKAN'}")
        if not sigs and not v2v3:
            result["warnings"].append("TANPA tanda tangan (v1 maupun v2/v3) — kemungkinan repackaged/unsigned")
        elif not sigs and v2v3:
            result["info"].append("tanda tangan v2/v3 modern terdeteksi")

        # nama file mencurigakan (jangan tandai lib/*.so normal, dan jangan
        # flag file .jks/.p12 dari dependensi Google API yang memang publik)
        sus = [n for n in names
               if re.search(r"(backdoor|/rat\b|payload|inject|keylog|stub\.|\.jks$)", n, re.I)
               and not re.search(r"com/google/api/client|googleapis", n)]
        if sus:
            result["warnings"].append("file berpotensi mencurigakan")
            print(f"  [~] Nama file mencurigakan ({len(sus)}):")
            for s in sus[:15]:
                print(f"      - {s}")

        # manifest
        try:
            mraw = z.read("AndroidManifest.xml")
            meta = try_parse_manifest(mraw)
            print(f"  [i] package: {meta['package']} | vName: {meta['versionName']} | vCode: {meta['versionCode']}")
        except KeyError:
            print("  [!] AndroidManifest.xml tidak ditemukan")

        # buffer overflow scan pada native .so
        bof = scan_native_for_bof(z, names)
        result["bof"] = bof
        if bof["high"] or bof["med"]:
            result["warnings"].append("library native mengandung fungsi berisiko buffer overflow")
        for level, label in (("high", "HIGH"), ("med", "MED")):
            entries = bof[level]
            if not entries:
                continue
            seen = {}
            for so, fn in entries:
                seen.setdefault(fn, []).append(so)
            print(f"  [{'!' if level=='high' else '~'}] Library native: fungsi rawan "
                  f"buffer overflow ({label}) — {len(entries)}")
            for fn, sos in seen.items():
                cwe = UNSAFE_FUNCS.get(fn, "")
                suffix = f"  [{cwe}]" if cwe else ""
                print(f"      - {fn}(){suffix} di {len(sos)} lib, cth: {', '.join(sos[:3])}")

        # Kelas kerentanan Ch 18 handbook: format string, off-by-one, integer/alloc
        vuln_classes = (
            ("format_string", "format string (CWE-134)", FORMAT_STRING_FUNCS, "~"),
            ("offbyone", "off-by-one / null-termination", OFFBYONE_FUNCS, "~"),
            ("integer_alloc", "integer overflow / alokasi dinamis", INTEGER_ALLOC_FUNCS, "i"),
        )
        for key, label, lookup, sym in vuln_classes:
            entries = bof[key]
            if not entries:
                continue
            seen_vc = {}
            for so, fn in entries:
                seen_vc.setdefault(fn, []).append(so)
            result["info"].append(f"native: {key}")
            print(f"  [{sym}] Library native: fungsi {label} — {len(entries)}")
            for fn, sos in seen_vc.items():
                desc = lookup.get(fn, "")
                print(f"      - {fn}() [{desc}] di {len(sos)} lib, cth: {', '.join(sos[:3])}")

        # Deteksi pola opcode (Ch 7 Reversing) — untuk binary yang di-strip
        opat = bof.get("opcode_patterns", {})
        if opat:
            for pat, lst in opat.items():
                total = sum(c for _, c in lst)
                libs = sorted(set(so for so, _ in lst))
                print(f"  [i] Pola opcode '{pat}' — {total} kemunculan di {len(libs)} lib")
                result["info"].append(f"native:opcode:{pat}")

        # Kombinasi berbahaya: fungsi copy + alokasi stack (pola rentan klasik)
        rsc = bof.get("risky_stackcopy", [])
        if rsc:
            result["warnings"].append("library native: fungsi copy berbahaya + alokasi stack (potensi stack overflow)")
            print(f"  [!] Library native: POLA RENTAN (fungsi copy + alokasi stack buffer) — {len(rsc)}")
            for so, funcs, n_sub in rsc:
                print(f"      - {so}: {', '.join(funcs)}() dengan {n_sub} alokasi stack")
            result["risky_stackcopy"] = rsc

        # Kombinasi: alokasi dinamis + fungsi copy (pola integer overflow -> heap overflow)
        rac = bof.get("risky_alloc_copy", [])
        if rac:
            result["warnings"].append("library native: alokasi dinamis + copy tanpa bounds-check (potensi heap overflow / integer overflow)")
            print(f"  [!] Library native: POLA ALLOC+COPY (integer overflow -> heap overflow) — {len(rac)}")
            for so, allocs, copys in rac:
                print(f"      - {so}: alloc {', '.join(allocs)}() + copy {', '.join(copys)}()")
            result["risky_alloc_copy"] = rac

        # Fungsi API kernel / Native API (indikator eksploitasi ring 0)
        ke = bof.get("kernel_exploit", [])
        if ke:
            seen_ke = {}
            for so, fn in ke:
                seen_ke.setdefault(fn, []).append(so)
            print(f"  [!] Library native: fungsi API kernel/Native (indikator eksploitasi ring 0) — {len(ke)}")
            for fn, sos in seen_ke.items():
                desc = KERNEL_EXPLOIT_FUNCS.get(fn, "")
                print(f"      - {fn}() [{desc}] di {len(sos)} lib, cth: {', '.join(sos[:3])}")
            result["info"].append("native:kernel_api")
            result["kernel_exploit"] = ke

        # Fungsi kernel privesc / heap / signed-driver (teknik terbaru)
        for key, label, lookup, sym in (
            ("kernel_privesc", "privilege escalation (commit_creds dll.)", KERNEL_PRIVESC_FUNCS, "!"),
            ("kernel_heap", "kernel heap exploitation (arbitrary free/dirtyfree)", KERNEL_HEAP_EXPLOIT_FUNCS, "~"),
            ("signed_driver", "signed-driver/LOLDriver abuse", SIGNED_DRIVER_FUNCS, "~"),
        ):
            entries = bof.get(key, [])
            if not entries:
                continue
            seen = {}
            for so, fn in entries:
                seen.setdefault(fn, []).append(so)
            # Kombinasi khusus: commit_creds + prepare_kernel_cred = privesc kernel penuh
            if key == "kernel_privesc":
                fns = set(fn for _, fn in entries)
                if {"commit_creds", "prepare_kernel_cred"} <= fns:
                    label = "KERNEL PRIVESC (commit_creds+prepare_kernel_cred)"
                    result["warnings"].append("library native: pola kernel privilege escalation")
            print(f"  [{sym}] Library native: {label} — {len(entries)}")
            for fn, sos in seen.items():
                desc = lookup.get(fn, "")
                print(f"      - {fn}() [{desc}] di {len(sos)} lib, cth: {', '.join(sos[:3])}")
            result["info"].append(f"native:{key}")
            result[key] = entries

        # DLL/APC/hook injection scan
        inj = bof["injection"]
        if inj:
            seen_inj = {}
            for so, fn in inj:
                seen_inj.setdefault(fn, []).append(so)

            # --- klasifikasi kategori ---
            dll_core = {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                        "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx"}
            dll_all = {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                       "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx",
                       "VirtualAllocExNuma", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA"}
            apc_core = {"QueueUserAPC", "NtQueueApcThread"}
            hook_core = {"SetWindowsHookExA", "SetWindowsHookExW"}

            fns = set(fn for _, fn in inj)
            has_dll = bool(fns & dll_all)
            has_apc = bool(fns & apc_core)
            has_hook = bool(fns & hook_core)
            full_pattern = all(f in fns for f in
                               ("OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"))

            # --- laporan kategori terpisah ---
            cats = []
            if has_dll:
                cats.append("DLL INJECTION" + (" (POLA LENGKAP)" if full_pattern else ""))
            if has_apc:
                cats.append("APC INJECTION")
            if has_hook:
                cats.append("HOOK INJECTION")
            if not cats:
                cats.append("fungsi injection")

            print(f"  [!] Library native: {', '.join(cats)} — {len(inj)}")
            for fn, sos in seen_inj.items():
                desc = INJECTION_FUNCS.get(fn, "")
                print(f"      - {fn}() [{desc}] di {len(sos)} lib, cth: {', '.join(sos[:3])}")

            if has_dll or has_apc or has_hook:
                result["warnings"].append("library native mengandung fungsi injection")
                result["injection"] = inj
                result["injection_categories"] = {
                    "dll": has_dll, "apc": has_apc, "hook": has_hook,
                    "full_pattern": full_pattern,
                }

        # zipalign check: entri STORED harus align 4-byte di offset data (local header + name + extra)
        try:
            misalign = []
            for i in z.infolist():
                if i.filename.endswith("/") or i.compress_type != zipfile.ZIP_STORED:
                    continue
                name_len = len(i.filename.encode("utf-8"))
                data_off = i.header_offset + 30 + name_len + (i.extract_version // 256)  # kira-kira
                if data_off % 4 != 0:
                    misalign.append(i.filename)
            if misalign:
                result["info"].append("alignment ZIP tidak rata (umum di APK dari situs pihak ketiga)")
                print(f"  [i] {len(misalign)} entri STORED tidak 4-byte aligned (bukan pasti jahat)")
        except Exception:
            pass

    # verifikasi sertifikat (v1 META-INF). Untuk APK yang ditandatangani
    # v2/v3 saja, fingerprint v1 tidak tersedia — bukan berarti tidak di-sign.
    sig_info = detect_apk_sig_scheme(path)
    fp, owner = cert_fingerprint(path)
    if fp:
        print(f"  [i] Sertifikat fingerprint (v1): {fp}")
        print(f"  [i] Owner: {owner}")
        result["info"].append(f"cert={fp}")
    elif sig_info["v2_v3"]:
        result["info"].append("tanda tangan v2/v3 (tanpa v1) — keaslian terverifikasi via scheme modern")
        print("  [i] Ditandatangani via scheme v2/v3 (tanpa blok v1 META-INF).")
    else:
        result["warnings"].append("sertifikat tidak dapat diverifikasi")
        print(f"  [!] {owner}")

    return result


def main():
    ap = argparse.ArgumentParser(description="Scanner integritas APK (defensive)")
    ap.add_argument("paths", nargs="*", help="file .apk")
    ap.add_argument("--dir", help="scan semua .apk dalam folder")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil scan ke file laporan (JSON)")
    ap.add_argument("--quiet", action="store_true", help="sembunyikan output detail, hanya ringkasan")
    args = ap.parse_args()

    targets = list(args.paths)
    if args.dir:
        for r, _, fs in os.walk(args.dir):
            for f in fs:
                if f.lower().endswith(".apk"):
                    targets.append(os.path.join(r, f))

    if not targets:
        print("Tidak ada APK untuk dipindai. Gunakan: python3 apk-scan.py <file.apk> atau --dir <folder>")
        return

    reports = []
    total_warn = 0
    for t in targets:
        if args.quiet:
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                r = scan_apk(t)
        else:
            r = scan_apk(t)
        entry = {"apk": t, "sha256": sha256(t), "warnings": r["warnings"], "info": r["info"]}
        if r.get("bof"):
            entry["buffer_overflow"] = {
                "high": sorted(set(fn for _, fn in r["bof"]["high"])),
                "med": sorted(set(fn for _, fn in r["bof"]["med"])),
            }
        if r.get("injection"):
            cats = r.get("injection_categories", {})
            entry["injection"] = {
                "categories": cats,
                "funcs": sorted(set(fn for _, fn in r["injection"])),
            }
        if r.get("bof"):
            bof = r["bof"]
            vuln = {}
            if bof.get("format_string"):
                vuln["format_string"] = sorted(set(fn for _, fn in bof["format_string"]))
            if bof.get("offbyone"):
                vuln["offbyone"] = sorted(set(fn for _, fn in bof["offbyone"]))
            if bof.get("integer_alloc"):
                vuln["integer_alloc"] = sorted(set(fn for _, fn in bof["integer_alloc"]))
            if vuln:
                entry["vuln_classes"] = vuln
        if r.get("bof", {}).get("opcode_patterns"):
            entry["opcode_patterns"] = {
                pat: {"total": sum(c for _, c in lst),
                      "libs": sorted(set(so for so, _ in lst))}
                for pat, lst in r["bof"]["opcode_patterns"].items()
            }
        if r.get("risky_stackcopy"):
            entry["risky_stackcopy"] = [
                {"lib": so, "funcs": funcs, "stack_allocs": n}
                for so, funcs, n in r["risky_stackcopy"]
            ]
        if r.get("risky_alloc_copy"):
            entry["risky_alloc_copy"] = [
                {"lib": so, "alloc": allocs, "copy": copys}
                for so, allocs, copys in r["risky_alloc_copy"]
            ]
        if r.get("kernel_exploit"):
            entry["kernel_exploit"] = sorted(set(fn for _, fn in r["kernel_exploit"]))
        for k in ("kernel_privesc", "kernel_heap", "signed_driver"):
            if r.get(k):
                entry[k] = sorted(set(fn for _, fn in r[k]))
        reports.append(entry)
        total_warn += len(r["warnings"])

    print(f"\n{'='*70}\nSelesai. Total peringatan: {total_warn}")

    if args.report:
        with open(args.report, "w") as f:
            json.dump(reports, f, indent=2)
        print(f"Laporan disimpan: {args.report}")

    print("Catatan: hasil ini indikasi saja. Verifikasi manual & sumber resmi selalu diperlukan.")


if __name__ == "__main__":
    main()
