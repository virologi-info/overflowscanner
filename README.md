# Security Scanners

A set of lightweight, dependency-free **defensive** security scanners written in Python for inspecting software artifacts and identifying potentially dangerous code patterns. These tools perform **static/heuristic analysis** and flag *indicators* for manual review — they are not vulnerability confirmations or exploit tools.

## Tools

| Tool | Target | What it scans |
|------|--------|---------------|
| `apk-scan.py` | Android APK | DEX/manifest structure, signature (v1 + v2/v3), buffer overflow (HIGH/MED), DLL/APC/hook injection, vulnerability classes (format string, off-by-one, integer/alloc), kernel/Native API, ROP/shellcode opcode patterns, alloc+copy patterns, repackaging |
| `exe-scan.py` | Windows EXE/PE (DLL/SYS) | PE structure (PE32/PE64), import table, protection flags (ASLR/DEP/SEH/CFG), Authenticode, buffer overflow, injection, kernel/Native API, kernel privesc, signed-driver abuse, opcode patterns, alloc+copy |
| `dmg-scan.py` | macOS DMG / Mach-O | Mounts DMG (read-only), scans all Mach-O binaries (incl. universal/x86+ARM), Mach-O imports, linked dylibs, code section, buffer overflow, injection, kernel APIs, opcode patterns |
| `pkg-scan.py` | npm / pip / go / ruby dependencies | Detects malicious / typosquatted / combosquatted packages and suspicious versions in dependency files (supply-chain defense) |
| `desync-scan.py` | HTTP request smuggling | Detects CL.TE / TE.CL / CL.CL / TE.TE desync indicators in raw requests and reverse-proxy configs (offline header analysis) |
| `secret-scan.py` | files / git staged changes | Detects leaked credentials (AWS, GitHub, Stripe, JWT, DB URIs, private keys); usable as a pre-commit hook |

## Key features (shared design)

- **Self-contained parsers** — no third-party dependencies (ELF, PE, and Mach-O parsed with `struct` only)
- **10 detection layers** applied consistently:
  1. Integrity / signature verification
  2. Buffer overflow (HIGH / MED)
  3. DLL / APC / hook injection
  4. Vulnerability classes (format string, off-by-one, integer/alloc)
  5. Opcode patterns + risky combinations (stack+copy, alloc+copy)
  6. Kernel / Native API (ring 0)
  7. Kernel privilege escalation
  8. Kernel heap exploitation / signed-driver abuse
  9. Modern ROP / shellcode payload patterns
  10. Alloc+copy (integer-overflow → heap-overflow) pattern
- **JSON reports** via `--report <file>.json`
- **Low false-positive design** — common-safe functions (e.g. `malloc`, `mmap`, `setuid`) are either excluded or use high thresholds

## Usage

```bash
# Scan an APK (or use --dir to scan a folder)
python3 apk-scan.py app.apk [--dir folder] [--report out.json]

# Scan a Windows EXE/DLL/SYS
python3 exe-scan.py app.exe [--report out.json]

# Scan a macOS DMG (mounts read-only, scans Mach-O binaries)
python3 dmg-scan.py app.dmg [--report out.json]

# Scan dependency files for suspicious/malicious packages
python3 pkg-scan.py package.json requirements.txt [--dir folder]

# Detect HTTP request smuggling / desync indicators (offline analysis)
python3 desync-scan.py request.txt [--config nginx.conf]

# Scan for leaked secrets (exit 1 blocks commit)
python3 secret-scan.py . --report secrets.json
python3 secret-scan.py --git .   # scan staged changes (pre-commit)
```

## Examples

```bash
python3 apk-scan.py id.co.appsname.name.apk
python3 exe-scan.py GrammarlyInstaller.exe --report gram_exe.json
python3 dmg-scan.py Grammarly.dmg
```

## Important disclaimer

All findings are **heuristic indicators** intended to prioritize **manual review** for **defensive / mitigation** purposes. The presence of a flagged function (e.g. `strcpy`, `memcpy`, `dlsym`) does **not** mean the file is malicious or vulnerable. Always verify results manually and obtain software only from official sources.

## Security notes

- A `.gitignore` is included to exclude credentials, large binaries, and build artifacts.
- Never commit secrets/tokens into this repository.
