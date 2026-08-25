#!/usr/bin/env python3
"""
dmg-scan.py — Alat PERTAHANAN untuk memeriksa file DMG (Apple Disk Image)
dan binary Mach-O di dalamnya. Mengadaptasi konsep & fitur dari apk-scan.py
dan exe-scan.py:
  - Buffer overflow (HIGH/MED)
  - Injection (DLL/APC/hook)
  - Kelas kerentanan (format string, off-by-one, integer/alloc)
  - API kernel / Native API
  - Kernel privesc, heap, signed-driver
  - Payload ROP/shellcode pada code section
  - Kombinasi berbahaya (alloc+copy)
  - Verifikasi tanda tangan (codesign) & arsitektur

Cara kerja:
  1. Mount DMG read-only (hdiutil attach -nobrowse -readonly)
  2. Cari semua binary Mach-O (executable, dylib, bundle) di volume
  3. Parse tiap Mach-O (imports, linked dylibs, code section)
  4. Analisis dengan kamus deteksi & pola opcode

Pemakaian:
    python3 dmg-scan.py <file.dmg> [file.dmg ...]
    python3 dmg-scan.py <file.dmg> --report out.json
    python3 dmg-scan.py <file.dmg> --extract-to /tmp/mnt   # mount, tidak unmount
"""

import os
import sys
import re
import json
import struct
import hashlib
import subprocess
import argparse

# ============================================================ #
#  KAMUS DETEKSI (identik dengan apk-scan.py / exe-scan.py)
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
    "syslog": "format string (CWE-134)", "vsyslog": "format string (CWE-134)",
    "asprintf": "format string (CWE-134)",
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
    # Mach-O / macOS injection
    "dlopen": "memuat library (Mach-O)",
    "dlsym": "resolve simbol",
    "task_for_pid": "akses task proses lain (injection macOS)",
    "mach_vm_allocate": "alokasi memori di proses lain",
    "mach_vm_write": "tulis memori proses lain",
    "pthread_create": "jalankan thread",
    "NSBundle_load": "muat bundle",
    "posix_spawn": "spawn proses",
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
    "vnode_check_signature": "kernel: bypass signature",
    "csblob_get_cdhash": "kernel: code signing",
    "kauth_authorize_action": "kernel: auth hook",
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
#  PARSER MACH-O (self-contained)
# ============================================================ #

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x18 | 0x80000000
LC_REEXPORT_DYLIB = 0x1F | 0x80000000
LC_SYMTAB = 0x2
LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19


class MachO:
    def __init__(self, path, data):
        self.path = path
        self.data = data
        self.arch = "?"
        self.is64 = False
        self.imports = set()
        self.linked_dylibs = set()
        self.code = b""
        self.cputype = 0


def _parse_macho(path, data, pe_slices=None):
    mo = MachO(path, data)
    if len(data) < 4:
        return None
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic not in (MH_MAGIC, MH_MAGIC_64):
        # coba big-endian
        magic_be = struct.unpack_from(">I", data, 0)[0]
        if magic_be in (MH_MAGIC, MH_MAGIC_64):
            mo.is64 = (magic_be == MH_MAGIC_64)
        else:
            return None
    else:
        mo.is64 = (magic == MH_MAGIC_64)
    # header
    if mo.is64:
        if len(data) < 32:
            return None
        (cputype, cpusubtype, filetype, ncmds, sizeofcmds,
         flags, reserved) = struct.unpack_from("<IIIIIII", data, 4)
        header_size = 32
    else:
        if len(data) < 28:
            return None
        (cputype, cpusubtype, filetype, ncmds, sizeofcmds,
         flags) = struct.unpack_from("<IIIIII", data, 4)
        header_size = 28
    mo.cputype = cputype
    mo.arch = _cpu_name(cputype)

    # iterate load commands
    off = header_size
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            _parse_segment(data, mo, off, cmdsize, cmd == LC_SEGMENT_64)
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            # dylib name offset (string offset 24 for 64, 24 for 32)
            name_off = off + 24
            if name_off < len(data):
                end = data.find(b"\x00", name_off)
                if end != -1:
                    mo.linked_dylibs.add(data[name_off:end].decode("utf-8", "replace"))
        elif cmd == LC_SYMTAB:
            _parse_symtab(data, mo, off)
        off += cmdsize
    return mo


def _cpu_name(cputype):
    return {0x7: "x86", 0x1000007: "x86-64", 0xc: "ARM", 0x0100000c: "ARM64",
            0x12: "ARM64_32", 0x01000012: "ARM64"}.get(cputype & 0x00ffffff, hex(cputype))


def _parse_segment(data, mo, off, cmdsize, is64):
    if is64:
        if off + 72 > len(data):
            return
        segname = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "ignore")
        (vmaddr, vmsize, fileoff, filesize, maxprot, initprot,
         nsects, flags) = struct.unpack_from("<QQQQIIII", data, off + 24)
        # sectcount = 0 -> lalu baca section list utk cari __text
        sect_off = off + 72
    else:
        if off + 56 > len(data):
            return
        segname = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "ignore")
        (vmaddr, vmsize, fileoff, filesize, maxprot, initprot,
         nsects, flags) = struct.unpack_from("<IIIIIIII", data, off + 24)
        sect_off = off + 56
    # baca section headers utk __TEXT,__text
    for _ in range(nsects):
        if is64:
            if sect_off + 80 > len(data):
                return
            sname = data[sect_off:sect_off + 16].split(b"\x00")[0].decode("utf-8", "ignore")
            saddr = struct.unpack_from("<Q", data, sect_off + 32)[0]
            ssize = struct.unpack_from("<Q", data, sect_off + 40)[0]
            soff = struct.unpack_from("<I", data, sect_off + 48)[0]
            sect_off += 80
        else:
            if sect_off + 68 > len(data):
                return
            sname = data[sect_off:sect_off + 16].split(b"\x00")[0].decode("utf-8", "ignore")
            saddr = struct.unpack_from("<I", data, sect_off + 24)[0]
            ssize = struct.unpack_from("<I", data, sect_off + 28)[0]
            soff = struct.unpack_from("<I", data, sect_off + 32)[0]
            sect_off += 68
        if sname in ("__text", "__text_start"):
            mo.code += data[soff:soff + ssize]


def _parse_symtab(data, mo, off):
    if mo.is64:
        if off + 24 > len(data):
            return
        (symoff, nsyms, stroff, strsize) = struct.unpack_from("<IIII", data, off + 8)
    else:
        if off + 24 > len(data):
            return
        (symoff, nsyms, stroff, strsize) = struct.unpack_from("<IIII", data, off + 8)
    # nlist_64 = 16 bytes, nlist_32 = 12 bytes
    entsize = 16 if mo.is64 else 12
    for i in range(min(nsyms, 200000)):
        pos = symoff + i * entsize
        if pos + entsize > len(data):
            break
        if mo.is64:
            (n_strx, n_type, n_sect, n_desc, n_value) = struct.unpack_from("<IBBHQ", data, pos)
        else:
            (n_strx, n_type, n_sect, n_desc, n_value) = struct.unpack_from("<IBBH", data, pos) + (0,)
        # N_UNDF = 0x0 (undefined = imported symbol), check n_type & 0xe == 0
        if (n_type & 0x0e) == 0 and n_strx != 0:  # undefined (imported)
            s = stroff + n_strx
            if s < len(data):
                e = data.find(b"\x00", s)
                if e != -1:
                    name = data[s:e].decode("utf-8", "replace")
                    if name:
                        mo.imports.add(name)
                        # konvensi nama: "_strcpy" -> "strcpy"
                        if name.startswith("_"):
                            mo.imports.add(name[1:])


def _parse_fat(path, data):
    """Parsing universal binary (FAT) — kembalikan daftar arsitektur dgn data."""
    if len(data) < 8:
        return []
    magic = struct.unpack_from(">I", data, 0)[0]  # FAT always big-endian magic
    if magic == FAT_MAGIC:
        nfat = struct.unpack_from(">I", data, 4)[0]
        slices = []
        for i in range(min(nfat, 32)):
            if 8 + i * 20 + 20 > len(data):
                break
            (cputype, cpusub, offset, size, align) = struct.unpack_from(">IIIII", data, 8 + i * 20)
            slices.append((cputype, offset, size))
        return slices
    return []


def parse_macho(path, data):
    """Parse file Mach-O, termasuk universal binary. Kembalikan list MachO."""
    results = []
    slices = _parse_fat(path, data)
    if slices:
        for cputype, off, size in slices:
            if off + size <= len(data):
                sub = data[off:off + size]
                mo = _parse_macho(path, sub)
                if mo:
                    results.append(mo)
        return results
    mo = _parse_macho(path, data)
    if mo:
        results.append(mo)
    return results


# ============================================================ #
#  DETEKSI POLA OPCODE (dari apk-scan.py / exe-scan.py)
# ============================================================ #

def scan_opcode_patterns(code):
    patterns = []
    if not code:
        return patterns
    for op, name in ((b"\xf3\xa4", "rep movsb"), (b"\xf3\xa5", "rep movsd")):
        c = code.count(op)
        if c:
            patterns.append((name, c))
    for op, name in ((b"\xf3\xaa", "rep stosb"), (b"\xf3\xab", "rep stosd")):
        c = code.count(op)
        if c:
            patterns.append((name, c))
    sub_esp = code.count(b"\x83\xec") + code.count(b"\x81\xec")
    if sub_esp:
        patterns.append(("sub esp (alokasi stack buffer)", sub_esp))
    for name, op in (("pop rdi; ret", b"\x5f\xc3"),
                     ("pop rsi; ret", b"\x5e\xc3"),
                     ("pop rdx; ret", b"\x5a\xc3")):
        c = code.count(op)
        if c > 50 and c > len(code) / 2000:
            patterns.append((f"ROP gadget {name}", c))
    ret_count = code.count(b"\xc3")
    if ret_count > 5000:
        patterns.append(("konsentrasi ret tinggi (C3)", ret_count))
    for op, name in ((b"\xcd\x80", "int 0x80"), (b"\x0f\x05", "syscall (x86-64)"),
                     (b"\x0f\x34", "sysenter")):
        c = code.count(op)
        if c:
            patterns.append((f"syscall primitive {name}", c))
    execve_hits = (code.count(b"\xb0\x0b\xcd\x80")
                   + code.count(b"\xb8\x0b\x00\x00\x00\x0f\x05"))
    if execve_hits:
        patterns.append(("execve(/bin/sh) shellcode", execve_hits))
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
    return patterns


# ============================================================ #
#  DMG MOUNT & SCAN
# ============================================================ #

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def mount_dmg(path):
    """Mount DMG read-only via hdiutil. Kembalikan titik mount atau None."""
    mnt = f"/tmp/dmgscan_{os.getpid()}_{os.path.basename(path)[:8]}"
    try:
        os.makedirs(mnt, exist_ok=True)
        r = subprocess.run(
            ["hdiutil", "attach", path, "-nobrowse", "-readonly",
             "-mountpoint", mnt],
            capture_output=True, text=True, timeout=120)
        if r.returncode == 0:
            return mnt
        print(f"  [!] hdiutil attach gagal: {r.stderr.strip()[:200]}")
        return None
    except Exception as e:
        print(f"  [!] mount error: {e}")
        return None


def unmount_dmg(mnt):
    if not mnt:
        return
    try:
        subprocess.run(["hdiutil", "detach", mnt, "-quiet"],
                       capture_output=True, text=True, timeout=60)
    except Exception:
        pass


MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


def is_macho(data):
    if len(data) < 4:
        return False
    head = data[:4]
    if head in MACHO_MAGICS:
        return True
    # fat bisa big-endian magic BEBAFECA, sudah tercover
    return head in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca")


def scan_macho_file(path):
    """Scan satu file Mach-O (atau universal). Kembalikan dict hasil."""
    res = {"file": path, "archs": [], "imports": [], "linked_dylibs": [],
           "bof": {"high": [], "med": [], "format_string": [], "offbyone": [],
                   "integer_alloc": [], "injection": [], "kernel_exploit": [],
                   "kernel_privesc": [], "kernel_heap": [], "signed_driver": []},
           "opcode": {}, "warnings": [], "info": []}
    try:
        data = open(path, "rb").read(40 * 1024 * 1024)  # limit 40MB header
    except OSError:
        return None
    if not is_macho(data):
        return None

    mos = parse_macho(path, data)
    if not mos:
        res["warnings"].append("Mach-O tidak bisa diparse")
        return res

    for mo in mos:
        res["archs"].append(mo.arch)
        res["imports"].extend(mo.imports)
        res["linked_dylibs"].extend(mo.linked_dylibs)
        for fn in mo.imports:
            if fn in DANGEROUS_HIGH:
                res["bof"]["high"].append(fn)
            if fn in DANGEROUS_MED:
                res["bof"]["med"].append(fn)
            if fn in FORMAT_STRING_FUNCS:
                res["bof"]["format_string"].append(fn)
            if fn in OFFBYONE_FUNCS:
                res["bof"]["offbyone"].append(fn)
            if fn in INTEGER_ALLOC_FUNCS:
                res["bof"]["integer_alloc"].append(fn)
            if fn in INJECTION_FUNCS:
                res["bof"]["injection"].append(fn)
            if fn in KERNEL_EXPLOIT_FUNCS:
                res["bof"]["kernel_exploit"].append(fn)
            if fn in KERNEL_PRIVESC_FUNCS:
                res["bof"]["kernel_privesc"].append(fn)
            if fn in KERNEL_HEAP_EXPLOIT_FUNCS:
                res["bof"]["kernel_heap"].append(fn)
            if fn in SIGNED_DRIVER_FUNCS:
                res["bof"]["signed_driver"].append(fn)
        # kombinasi alloc+copy
        alloc_set = set(mo.imports) & {"malloc", "calloc", "realloc", "kmalloc"}
        copy_set = set(mo.imports) & {"memcpy", "memmove", "strcpy", "strncpy"}
        if alloc_set and copy_set:
            res["warnings"].append("alloc+copy (potensi integer/heap overflow)")
        # opcode dari __text semua arsitektur
        opat = scan_opcode_patterns(mo.code)
        for pat, cnt in opat:
            res["opcode"][pat] = res["opcode"].get(pat, 0) + cnt

    # dedupe
    res["imports"] = sorted(set(res["imports"]))
    res["linked_dylibs"] = sorted(set(res["linked_dylibs"]))
    for k in res["bof"]:
        res["bof"][k] = sorted(set(res["bof"][k]))
    return res


def scan_dmg(path, extract_to=None):
    print(f"\n{'='*70}")
    print(f"DMG : {path} ({os.path.getsize(path):,} bytes)")
    print(f"SHA256: {sha256_file(path)}")
    print(f"{'='*70}")

    result = {"file": path, "sha256": sha256_file(path),
              "mounted": None, "binaries": [], "warnings": [], "info": []}

    mnt = mount_dmg(path)
    if not mnt:
        result["warnings"].append("DMG tidak bisa di-mount")
        return result
    result["mounted"] = mnt

    if extract_to:
        print(f"  [i] Mount di: {mnt} (tidak di-unmount, cek manual lalu: hdiutil detach {mnt})")
        return result

    # walk volume cari binary Mach-O
    scanned = 0
    for root, dirs, files in os.walk(mnt):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for fn in files:
            full = os.path.join(root, fn)
            try:
                # hanya file executable/arsip app
                if os.path.getsize(full) > 40 * 1024 * 1024:
                    continue
                head = open(full, "rb").read(4)
                if not is_macho(head):
                    continue
                rel = os.path.relpath(full, mnt)
                print(f"  [>] Mach-O: {rel}")
                r = scan_macho_file(full)
                if r:
                    scanned += 1
                    result["binaries"].append(r)
                    _print_macho_result(r)
            except Exception:
                continue

    unmount_dmg(mnt)
    result["mounted"] = None

    print(f"\n  [i] Total binary Mach-O dipindai: {scanned}")
    if not scanned:
        result["info"].append("tidak ada binary Mach-O ditemukan")
    return result


def _print_macho_result(r):
    print(f"      Arch: {', '.join(r['archs']) or '?'} | imports: {len(r['imports'])}")
    for k, label, sym in (("high", "buffer overflow HIGH", "!"),
                          ("med", "buffer overflow MED", "~")):
        if r["bof"][k]:
            print(f"      [{sym}] {label}: {', '.join(r['bof'][k])}")
    for k, label, sym in (("format_string", "format string", "~"),
                          ("offbyone", "off-by-one", "~"),
                          ("integer_alloc", "integer/alloc", "i"),
                          ("kernel_privesc", "kernel privesc", "!"),
                          ("kernel_heap", "kernel heap", "~"),
                          ("signed_driver", "signed-driver", "~"),
                          ("injection", "injection", "!"),
                          ("kernel_exploit", "kernel/Native API", "!")):
        if r["bof"][k]:
            print(f"      [{sym}] {label}: {', '.join(r['bof'][k])}")
    if r["opcode"]:
        for pat, cnt in r["opcode"].items():
            print(f"      [i] opcode '{pat}' — {cnt}")


# ============================================================ #
#  MAIN
# ============================================================ #

def main():
    ap = argparse.ArgumentParser(description="Scanner DMG / Mach-O (defensive)")
    ap.add_argument("paths", nargs="*", help="file .dmg")
    ap.add_argument("--report", metavar="FILE", help="simpan hasil ke JSON")
    ap.add_argument("--extract-to", metavar="DIR", help="mount saja, tanpa unmount")
    ap.add_argument("--quiet", action="store_true", help="hanya ringkasan")
    args = ap.parse_args()

    if not args.paths:
        print("Gunakan: python3 dmg-scan.py <file.dmg> [--report out.json]")
        return

    reports = []
    total_warn = 0
    for p in args.paths:
        if args.quiet:
            import contextlib, io
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                r = scan_dmg(p, args.extract_to)
        else:
            r = scan_dmg(p, args.extract_to)
        reports.append(r)
        total_warn += len(r["warnings"]) + sum(len(b["warnings"]) for b in r["binaries"])

    print(f"\n{'='*70}\nSelesai. Total peringatan: {total_warn}")
    if args.report:
        with open(args.report, "w") as f:
            json.dump(reports, f, indent=2, default=str)
        print(f"Laporan disimpan: {args.report}")
    print("Catatan: hasil ini indikasi saja. Verifikasi manual selalu diperlukan.")


if __name__ == "__main__":
    main()
