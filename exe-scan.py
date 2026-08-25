#!/usr/bin/env python3
"""
exe-scan.py — Alat PERTAHANAN untuk memeriksa file EXE/PE Windows
(dan DLL/driver). Mengadaptasi konsep & fitur dari apk-scan.py:
  - Buffer overflow (HIGH/MED)
  - Injection (DLL/APC/hook)
  - Kelas kerentanan (format string, off-by-one, integer/alloc)
  - API kernel / Native API
  - Kernel privesc, heap, signed-driver
  - Payload ROP/shellcode pada code section (.text)
  - Kombinasi berbahaya (alloc+copy, stack+copy)
  - Verifikasi proteksi PE (ASLR/DEP/SEH/CFG) & Authenticode

Pemakaian:
    python3 exe-scan.py <file.exe/dll/sys> [file ...]
    python3 exe-scan.py --dir <folder>
    python3 exe-scan.py <file> --report out.json
"""

import os
import sys
import re
import json
import struct
import hashlib
import argparse

# ============================================================ #
#  KAMUS DETEKSI (identik dengan apk-scan.py)
# ============================================================ #

UNSAFE_FUNCS = {
    "strcpy": "CWE-121/CWE-676", "strcat": "CWE-121",
    "sprintf": "CWE-134", "vsprintf": "CWE-134",
    "gets": "CWE-242", "scanf": "CWE-120",
    "vscanf": "CWE-120", "wscanf": "CWE-120",
    "lstrcpya": "CWE-121 (Windows)", "lstrcpy": "CWE-121 (Windows)",
    "strcmp": "CWE-126 (buffer overread)",
    "memcpy": "CWE-121", "strncpy": "CWE-120",
    "sscanf": "CWE-120", "fscanf": "CWE-120", "vsscanf": "CWE-120",
    "memmove": "CWE-121", "wcscpy": "CWE-121", "wcscat": "CWE-121",
    "snprintf": "CWE-120 (perlu cek ukuran)", "strncat": "CWE-193",
    "strlen": "info", "read": "info", "recv": "info",
    "malloc": "info", "calloc": "info", "realloc": "info", "free": "info",
}

DANGEROUS_HIGH = {"strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf",
                  "vscanf", "wscanf", "lstrcpya", "lstrcpy"}
DANGEROUS_MED = {"memcpy", "strncpy", "sscanf", "fscanf", "vsscanf",
                 "memmove", "wcscpy", "wcscat", "snprintf", "strncat"}
INFO_FUNCS = {"strlen", "read", "recv", "malloc", "calloc", "realloc", "free"}

FORMAT_STRING_FUNCS = {
    "printf": "format string (CWE-134)", "fprintf": "format string (CWE-134)",
    "sprintf": "format string (CWE-134)", "snprintf": "format string (CWE-134, perlu cek)",
    "vsprintf": "format string (CWE-134)", "vsnprintf": "format string (CWE-134, perlu cek)",
    "vprintf": "format string (CWE-134)", "vfprintf": "format string (CWE-134)",
    "wsprintfW": "format string (CWE-134)", "wsprintfA": "format string (CWE-134)",
}

OFFBYONE_FUNCS = {
    "strncpy": "null-termination risk (CWE-170)",
    "strncat": "off-by-one null write (CWE-193)",
    "strlcpy": "perlu cek (umumnya aman)",
    "strlcat": "perlu cek (umumnya aman)",
    "memcpy": "off-by-one bila ukuran salah (CWE-193)",
}

INTEGER_ALLOC_FUNCS = {
    "malloc": "integer overflow risk (CWE-190/787)",
    "calloc": "integer overflow risk (CWE-190/787)",
    "realloc": "integer overflow risk (CWE-190/787)",
    "alloca": "integer overflow risk (CWE-190)",
}

INJECTION_FUNCS = {
    "OpenProcess": "DLL injection (buka proses target)",
    "VirtualAllocEx": "DLL injection (alokasi memori di proses lain)",
    "VirtualAllocExNuma": "DLL injection",
    "WriteProcessMemory": "DLL injection (tulis kode ke proses lain)",
    "CreateRemoteThread": "DLL injection (jalankan thread di proses lain)",
    "CreateRemoteThreadEx": "DLL injection",
    "LoadLibraryA": "memuat DLL", "LoadLibraryW": "memuat DLL",
    "LoadLibraryExA": "memuat DLL",
    "QueueUserAPC": "APC injection", "NtQueueApcThread": "APC injection",
    "SetWindowsHookExA": "hook injection", "SetWindowsHookExW": "hook injection",
    "NtCreateThreadEx": "DLL injection (undoc)",
    "VirtualAlloc": "alokasi memori (perlu konteks)",
}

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

KERNEL_PRIVESC_FUNCS = {
    "commit_creds": "kernel privesc (ganti creds)",
    "prepare_kernel_cred": "kernel privesc (buat root creds)",
    "override_creds": "kernel privesc",
    "revert_creds": "kernel privesc",
}

KERNEL_HEAP_EXPLOIT_FUNCS = {
    "kfree": "kernel heap free (arbitrary free risk)",
    "kmalloc": "kernel heap alloc", "kzalloc": "kernel heap alloc",
    "kmem_cache_alloc": "kernel heap cache alloc",
    "kmem_cache_free": "kernel heap cache free",
    "krealloc": "kernel heap realloc", "kcalloc": "kernel heap alloc (zeroed)",
    "kvmalloc": "kernel heap alloc",
}

SIGNED_DRIVER_FUNCS = {
    "NtLoadDriver": "load kernel driver (signed driver abuse)",
    "ZwLoadDriver": "load kernel driver",
    "NtUnloadDriver": "unload kernel driver",
    "CreateServiceW": "buat service (staging driver)",
    "CreateServiceA": "buat service (staging driver)",
    "NtCreateFile": "file ops kernel", "ZwCreateFile": "file ops kernel",
    "NtWriteFile": "file ops kernel",
}

# ============================================================ #
#  PARSER PE (self-contained, tanpa dependensi eksternal)
# ============================================================ #

IMAGE_SCN_MEM_EXECUTE = 0x20000000


class PEInfo:
    """Bungkus hasil parsing PE: imports + code section + proteksi."""

    def __init__(self):
        self.imports = set()        # nama fungsi (termasuk nama DLL)
        self.import_dll = set()     # nama DLL yang di-import
        self.code = b""             # isi section executable (.text)
        self.machine = 0
        self.characteristics = 0
        self.dll_characteristics = 0
        self.entry = 0
        self.num_sections = 0
        self.sections = []          # (name, virtual_size, raw_size, chars)
        self.section_map = []       # (rva, raw_ptr, raw_size, vsize) untuk RVA->offset
        self.overlay_offset = None
        self.overlay_size = 0
        self.security_rva = 0
        self.security_size = 0

    def rva_to_offset(self, rva):
        """Konversi RVA (virtual address) ke file offset via section map."""
        for (vaddr, raw_ptr, raw_size, vsize) in self.section_map:
            if vaddr <= rva < vaddr + max(vsize, raw_size):
                off = raw_ptr + (rva - vaddr)
                if off < raw_ptr + raw_size:
                    return off
        return None


def parse_pe(data):
    """Parsing minimal PE32/PE32+ untuk import table, section executable,
    dan fitur proteksi (DllCharacteristics). Kembalikan PEInfo atau None."""
    pe = PEInfo()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        return None

    coff = pe_off + 4
    (machine, num_sections, timestamp, ptr_sym, num_sym,
     opt_size, characteristics) = struct.unpack_from("<HHIIIHH", data, coff)
    pe.machine = machine
    pe.characteristics = characteristics
    pe.num_sections = num_sections

    opt = coff + 20
    if opt + opt_size > len(data):
        return None
    magic = struct.unpack_from("<H", data, opt)[0]
    is64 = (magic == 0x20B)

    # --- Optional Header ---
    if is64:
        # IMAGE_OPTIONAL_HEADER64: ... DllCharacteristics di offset 70 dari opt
        dll_chars_off = opt + 70
        entry_off = opt + 16
    else:
        dll_chars_off = opt + 70
        entry_off = opt + 16
    pe.entry = struct.unpack_from("<I", data, entry_off)[0] if entry_off + 4 <= len(data) else 0
    pe.dll_characteristics = struct.unpack_from("<H", data, dll_chars_off)[0] if dll_chars_off + 2 <= len(data) else 0

    # --- Section headers ---
    sec_off = opt + opt_size
    sec_fmt = "<8sIIIIIIHHI"
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        (name, vsize, vaddr, raw_size, raw_ptr, reloc_ptr,
         line_ptr, nreloc, nline, chars) = struct.unpack_from(sec_fmt, data, off)
        name = name.rstrip(b"\x00").decode("utf-8", "ignore")
        pe.sections.append((name, vsize, raw_size, chars))
        pe.section_map.append((vaddr, raw_ptr, raw_size, vsize))
        if chars & IMAGE_SCN_MEM_EXECUTE and raw_ptr > 0:
            pe.code += data[raw_ptr:raw_ptr + raw_size]

    # --- DataDirectories ---
    datadir_start = opt + 112 if is64 else opt + 96
    # Security Directory = index 4 (Authenticode table)
    pe.security_rva, pe.security_size = struct.unpack_from("<II", data, datadir_start + 4 * 8)

    # --- Import table (DataDirectory[1]) ---
    # Index 1 = Import (tiap entry 8 byte).
    datadir_off = datadir_start + 8
    imp_rva = struct.unpack_from("<I", data, datadir_off)[0]
    if imp_rva:
        imp_off = pe.rva_to_offset(imp_rva)
        if imp_off is not None:
            _parse_imports(data, pe, imp_off, is64)

    # --- Overlay (data setelah end of last section) ---
    try:
        max_raw_end = 0
        for _, vsize, raw_size, _ in pe.sections:
            # kita simpan raw_ptr? di sini pakai pendekatan via section raw end
            pass
        # hitung ulang dari raw pointers
        max_end = 0
        for i in range(num_sections):
            off = sec_off + i * 40
            if off + 40 > len(data):
                break
            raw_size, raw_ptr = struct.unpack_from("<II", data, off + 16)
            if raw_ptr and raw_ptr + raw_size > max_end:
                max_end = raw_ptr + raw_size
        if max_end and max_end < len(data):
            pe.overlay_offset = max_end
            pe.overlay_size = len(data) - max_end
    except Exception:
        pass

    return pe


def _parse_imports(data, pe, imp_rva, is64):
    """Iterasi import descriptor untuk mengekstrak fungsi (nama) & DLL."""
    try:
        # Konversi RVA -> offset tidak sepele tanpa pe-parse penuh section.
        # Pendekatan: import table biasanya di .rdata/.idata. Kita cari
        # IMAGE_IMPORT_DESCRIPTOR (20 byte) secara langsung pada offset imp_rva
        # jika RVA == file offset (common untuk non-packed). Untuk robust,
        # coba raw scan nama "DLL" di seluruh file sebagai fallback.
        # Di sini kita lakukan parse pada offset = imp_rva (asumsi RVA==offset,
        # valid untuk banyak binary sederhana & membantu self-contained).
        off = imp_rva
        IMAGE_IMPORT_DESCRIPTOR = "<IIIIIIIIII"
        while off + 20 <= len(data):
            (orig_first_thunk, timestamp, forwarder, name_rva,
             first_thunk, _, _, _, _, _) = struct.unpack_from(IMAGE_IMPORT_DESCRIPTOR, data, off)
            if orig_first_thunk == 0 and first_thunk == 0 and name_rva == 0:
                break
            name_off = pe.rva_to_offset(name_rva)
            if name_off is not None and name_off < len(data):
                end = data.find(b"\x00", name_off)
                if end != -1:
                    dll = data[name_off:end].decode("utf-8", "replace")
                    if dll:
                        pe.import_dll.add(dll.lower())
            # thunk array: nama fungsi via hint (2 byte) + nama string
            thunk = orig_first_thunk if orig_first_thunk else first_thunk
            thunk_off = pe.rva_to_offset(thunk)
            if thunk_off is None:
                off += 20
                continue
            if is64:
                for _t in range(20000):
                    pos = thunk_off + _t * 8
                    if pos + 8 > len(data):
                        break
                    val = struct.unpack_from("<Q", data, pos)[0]
                    if val == 0:
                        break
                    if not (val & 0x8000000000000000):  # IMAGE_ORDINAL_FLAG
                        str_off = pe.rva_to_offset(val + 2)  # skip hint
                        if str_off is not None and str_off < len(data):
                            e2 = data.find(b"\x00", str_off)
                            if e2 != -1:
                                pe.imports.add(data[str_off:e2].decode("utf-8", "replace"))
            else:
                for _t in range(20000):
                    pos = thunk_off + _t * 4
                    if pos + 4 > len(data):
                        break
                    val = struct.unpack_from("<I", data, pos)[0]
                    if val == 0:
                        break
                    if not (val & 0x80000000):
                        str_off = pe.rva_to_offset(val + 2)
                        if str_off is not None and str_off < len(data):
                            e2 = data.find(b"\x00", str_off)
                            if e2 != -1:
                                pe.imports.add(data[str_off:e2].decode("utf-8", "replace"))
            off += 20
    except Exception:
        pass


# ============================================================ #
#  DETEKSI POLA OPCODE (dari apk-scan.py)
# ============================================================ #

def scan_opcode_patterns(code):
    """Deteksi pola kode mesin berbahaya pada code section (.text)."""
    patterns = []
    if not code:
        return patterns

    # rep movsb/movsd (memcpy-like)
    for op, name in ((b"\xf3\xa4", "rep movsb"), (b"\xf3\xa5", "rep movsd")):
        c = code.count(op)
        if c:
            patterns.append((name, c))
    for op, name in ((b"\xf3\xaa", "rep stosb"), (b"\xf3\xab", "rep stosd")):
        c = code.count(op)
        if c:
            patterns.append((name, c))

    # sub esp (alokasi stack buffer)
    sub_esp = code.count(b"\x83\xec") + code.count(b"\x81\xec")
    if sub_esp:
        patterns.append(("sub esp (alokasi stack buffer)", sub_esp))

    # ROP gadgets (ambang tinggi utk hindari false positive)
    for name, op in (("pop rdi; ret", b"\x5f\xc3"),
                     ("pop rsi; ret", b"\x5e\xc3"),
                     ("pop rdx; ret", b"\x5a\xc3")):
        c = code.count(op)
        if c > 50 and c > len(code) / 2000:
            patterns.append((f"ROP gadget {name}", c))
    ret_count = code.count(b"\xc3")
    if ret_count > 5000:
        patterns.append(("konsentrasi ret tinggi (C3)", ret_count))

    # syscall / execve primitives
    for op, name in ((b"\xcd\x80", "int 0x80"), (b"\x0f\x05", "syscall (x86-64)"),
                     (b"\x0f\x34", "sysenter")):
        c = code.count(op)
        if c:
            patterns.append((f"syscall primitive {name}", c))
    execve_hits = (code.count(b"\xb0\x0b\xcd\x80")
                   + code.count(b"\xb8\x0b\x00\x00\x00\x0f\x05"))
    if execve_hits:
        patterns.append(("execve(/bin/sh) shellcode", execve_hits))

    # NOP sled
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

    # endbr64 (CET)
    endbr = code.count(b"\xf3\x0f\x1e\xfa")
    if endbr:
        patterns.append(("endbr64 (CET present)", endbr))

    return patterns


# ============================================================ #
#  SCAN UTAMA
# ============================================================ #

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def check_authenticode(data):
    """Deteksi kehadiran sertifikat Authenticode (WIN_CERTIFICATE) di overlay."""
    # Sederhana: tanda tangan Authenticode berisi "CERTIFICATE"/"PKCS"
    # AUTHENTICODE_PKCS7 = 0x2. Kita deteksi magic di overlay.
    cert = False
    try:
        pe = parse_pe(data)
        if pe and pe.security_rva and pe.security_size:
            # Security Directory berisi WIN_CERTIFICATE.
            # RVA di sini == file offset (Authenticode table selalu di overlay,
            # di mana RVA == raw offset). Baca header WIN_CERTIFICATE.
            off = pe.security_rva
            if off + 8 <= len(data):
                (length, rev, ctype) = struct.unpack_from("<IHH", data, off)
                # AUTHENTICODE_PKCS7 = 0x2, WIN_CERT_REVISION_2_0 = 0x200
                if ctype in (0x2, 0x1) and 8 < length < len(data):
                    cert = True
    except Exception:
        pass
    return cert


def scan_exe(path):
    print(f"\n{'='*70}")
    print(f"FILE : {path} ({os.path.getsize(path):,} bytes)")
    print(f"SHA256: {sha256(path)}")
    print(f"{'='*70}")

    result = {"warnings": [], "info": []}
    data = None
    try:
        data = open(path, "rb").read()
    except OSError as e:
        print(f"  [!] Tidak bisa membaca: {e}")
        return result

    pe = parse_pe(data)
    if pe is None:
        result["warnings"].append("bukan file PE yang valid")
        print("  [!] BUKAN file PE/EXE yang valid")
        return result

    # --- Info dasar & proteksi ---
    arch = {0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "ARM64"}.get(pe.machine, hex(pe.machine))
    print(f"  [i] Machine: {arch} | Sections: {pe.num_sections} | Entry: {hex(pe.entry)}")

    dc = pe.dll_characteristics
    prot = {
        "ASLR": bool(dc & 0x40),
        "DEP (NX)": bool(dc & 0x100),
        "SEH": bool(dc & 0x400),           # /SAFESEH (0x400=no SEH)
        "CFG (Control Flow Guard)": bool(dc & 0x4000),
        "HighEntropyVA": bool(dc & 0x20),
        "ForceIntegrity": bool(dc & 0x80),
    }
    missing = [k for k, v in prot.items() if not v and k != "SEH"]
    no_seh = not prot["SEH"]
    print(f"  [i] Proteksi: " + ", ".join(f"{k}={v}" for k, v in prot.items()))
    for k, v in prot.items():
        if not v and k != "SEH":
            result["warnings"].append(f"proteksi {k} tidak aktif")
    if no_seh:
        result["warnings"].append("tanpa /SAFESEH")

    # --- Authenticode ---
    auth = check_authenticode(data)
    print(f"  [i] Authenticode signature: {'ADA' if auth else 'TIDAK DITEMUKAN'}")
    if not auth:
        result["info"].append("tidak ada tanda tangan Authenticode")
    if pe.overlay_offset and pe.overlay_size:
        print(f"  [i] Overlay: {pe.overlay_size:,} bytes (data setelah section)")

    # --- Klasifikasi fungsi dari import ---
    imports = pe.imports
    import_dll = pe.import_dll
    if imports:
        print(f"  [i] Import fungsi: {len(imports)} | DLL: {len(import_dll)}")
        if import_dll:
            print(f"      DLL: {', '.join(sorted(import_dll)[:10])}"
                  + ("..." if len(import_dll) > 10 else ""))

    bof = {"high": [], "med": [], "format_string": [], "offbyone": [],
           "integer_alloc": [], "injection": [], "kernel_exploit": [],
           "kernel_privesc": [], "kernel_heap": [], "signed_driver": []}
    for fn in imports:
        if fn in DANGEROUS_HIGH:
            bof["high"].append(fn)
        if fn in DANGEROUS_MED:
            bof["med"].append(fn)
        if fn in FORMAT_STRING_FUNCS:
            bof["format_string"].append(fn)
        if fn in OFFBYONE_FUNCS:
            bof["offbyone"].append(fn)
        if fn in INTEGER_ALLOC_FUNCS:
            bof["integer_alloc"].append(fn)
        if fn in INJECTION_FUNCS:
            bof["injection"].append(fn)
        if fn in KERNEL_EXPLOIT_FUNCS:
            bof["kernel_exploit"].append(fn)
        if fn in KERNEL_PRIVESC_FUNCS:
            bof["kernel_privesc"].append(fn)
        if fn in KERNEL_HEAP_EXPLOIT_FUNCS:
            bof["kernel_heap"].append(fn)
        if fn in SIGNED_DRIVER_FUNCS:
            bof["signed_driver"].append(fn)

    # --- Output tiap kategori ---
    for level, label, sym in (("high", "buffer overflow HIGH", "!"),
                              ("med", "buffer overflow MED", "~")):
        if bof[level]:
            result["warnings"].append(f"fungsi {label}")
            print(f"  [{sym}] Fungsi {label}: {', '.join(sorted(set(bof[level])))}")

    for key, label, lookup, sym in (
        ("format_string", "format string", FORMAT_STRING_FUNCS, "~"),
        ("offbyone", "off-by-one / null-termination", OFFBYONE_FUNCS, "~"),
        ("integer_alloc", "integer overflow / alokasi dinamis", INTEGER_ALLOC_FUNCS, "i"),
        ("kernel_privesc", "kernel privilege escalation", KERNEL_PRIVESC_FUNCS, "!"),
        ("kernel_heap", "kernel heap exploitation", KERNEL_HEAP_EXPLOIT_FUNCS, "~"),
        ("signed_driver", "signed-driver/LOLDriver abuse", SIGNED_DRIVER_FUNCS, "~"),
    ):
        if bof[key]:
            fns = sorted(set(bof[key]))
            print(f"  [{sym}] Fungsi {label}: " + ", ".join(
                f"{f}[{lookup.get(f,'')}]" for f in fns))
            result["info"].append(f"native:{key}")

    # --- Injection (DLL/APC/hook) ---
    inj = bof["injection"]
    if inj:
        core = {"OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                "CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx"}
        fns = set(inj)
        full = all(x in fns for x in ("OpenProcess", "VirtualAllocEx",
                                      "WriteProcessMemory", "CreateRemoteThread"))
        has_apc = bool(fns & {"QueueUserAPC", "NtQueueApcThread"})
        has_hook = bool(fns & {"SetWindowsHookExA", "SetWindowsHookExW"})
        label = "DLL INJECTION (POLA LENGKAP)" if full else "fungsi injection"
        if has_apc:
            label += " + APC"
        if has_hook:
            label += " + HOOK"
        result["warnings"].append("fungsi DLL/APC injection")
        print(f"  [!] {label}: {', '.join(sorted(set(inj)))}")

    # --- Kernel / Native API ---
    if bof["kernel_exploit"]:
        result["info"].append("native:kernel_api")
        print(f"  [!] Fungsi API kernel/Native (indikator ring 0): "
              f"{', '.join(sorted(set(bof['kernel_exploit'])))}")

    # --- Kombinasi alloc+copy (pola CVE) ---
    alloc_set = set(bof["integer_alloc"])
    copy_set = set(bof["med"]) | (set(imports) & {"memcpy", "memmove"})
    if alloc_set and copy_set:
        result["warnings"].append("alokasi dinamis + copy (potensi integer/heap overflow)")
        print(f"  [!] POLA ALLOC+COPY (integer overflow -> heap overflow): "
              f"alloc {', '.join(sorted(alloc_set))} + copy {', '.join(sorted(copy_set))}")

    # --- Opcode patterns ---
    opat = scan_opcode_patterns(pe.code)
    if opat:
        for pat, cnt in opat:
            print(f"  [i] Pola opcode '{pat}' — {cnt} kemunculan")
            result["info"].append(f"opcode:{pat}")

    # simpan data utk laporan
    result["imports"] = sorted(imports)
    result["dll"] = sorted(import_dll)
    result["bof"] = bof
    result["opcode"] = dict(opat)
    result["protections"] = prot
    result["authenticode"] = auth
    result["arch"] = arch
    return result


# ============================================================ #
#  MAIN
# ============================================================ #

def main():
    ap = argparse.ArgumentParser(description="Scanner EXE/PE Windows (defensive)")
    ap.add_argument("paths", nargs="*", help="file .exe/.dll/.sys")
    ap.add_argument("--dir", help="scan semua file PE dalam folder")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil ke file JSON")
    ap.add_argument("--quiet", action="store_true", help="hanya ringkasan")
    args = ap.parse_args()

    targets = list(args.paths)
    if args.dir:
        exts = {".exe", ".dll", ".sys", ".ocx", ".cpl", ".scr"}
        for r, _, fs in os.walk(args.dir):
            for f in fs:
                if os.path.splitext(f)[1].lower() in exts:
                    targets.append(os.path.join(r, f))
    if not targets:
        print("Tidak ada file. Gunakan: python3 exe-scan.py <file.exe> atau --dir <folder>")
        return

    reports = []
    total_warn = 0
    for t in targets:
        if args.quiet:
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                r = scan_exe(t)
        else:
            r = scan_exe(t)
        reports.append({
            "file": t, "sha256": sha256(t),
            "warnings": r["warnings"], "info": r["info"],
            "arch": r.get("arch"), "authenticode": r.get("authenticode"),
            "protections": r.get("protections"),
            "buffer_overflow": {"high": r["bof"]["high"], "med": r["bof"]["med"]},
            "injection": r["bof"]["injection"],
            "kernel_api": r["bof"]["kernel_exploit"],
            "kernel_privesc": r["bof"]["kernel_privesc"],
            "signed_driver": r["bof"]["signed_driver"],
            "format_string": r["bof"]["format_string"],
            "opcode_patterns": r.get("opcode", {}),
        })
        total_warn += len(r["warnings"])

    print(f"\n{'='*70}\nSelesai. Total peringatan: {total_warn}")
    if args.report:
        with open(args.report, "w") as f:
            json.dump(reports, f, indent=2)
        print(f"Laporan disimpan: {args.report}")
    print("Catatan: hasil ini indikasi saja. Verifikasi manual selalu diperlukan.")


if __name__ == "__main__":
    main()
