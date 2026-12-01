# UCPD.sys Config Extractor

Extract the configs of Windows "User Choice Protection Driver" (`UCPD.sys`) 

(For example, the trusted third-party whitelist - i.e. which processes / signers are allowed to change the default browser (`UserChoice`).)

---

## Files

### Unified script (recommended)

| File | Description |
|---|---|
| `ucpd_analyze.py` | One-shot tool covering the full pipeline: read registry → base64 decode → extract encrypted config → Unicorn decrypt → TLV parse → print output |

## Dependencies

- Required: Python 3.7+ (decode + parse need only the standard library)
- **Decryption requires**: `pefile`, `unicorn`, `capstone`

```powershell
python -m pip install pefile unicorn capstone
```

---

## Usage

```powershell
# Full pipeline: read registry → decrypt → print whitelist
python ucpd_analyze.py

# Use a local DR_0000.bin (skip the registry read)
python ucpd_analyze.py --offline

# Only base64-decode the registry value into DR_0000.bin (no decryption)
python ucpd_analyze.py --decode-only

# Hex-dump the .rdata section (ciphertext, before decryption)
python ucpd_analyze.py --dump

# Extract ASCII/UTF-16 strings from UCPD.sys
python ucpd_analyze.py --strings
```

Optional arguments:

| Argument | Default | Description |
|---|---|---|
| `--outdir` | `C:\Users\UserName\analysis\UCPD` | Output directory (holds `DR_0000.bin`, `decrypted_config.bin`) |
| `--driver` | `C:\Users\UserName\analysis\UCPD\UCPD.sys` | Driver file path (mapped into the emulator for decryption) |

---

## Sample output

```
========== UCPD trusted whitelist ==========

[path prefix] (type=0x3ea) matched by install directory (e.g. \kingsoft\)
  \safemon\          # 360 Safeguard
  \kingsoft\         # Kingsoft Antivirus
  \opera\            # Opera browser
  ...

[file name · Microsoft processes] (type=0x3eb) single-factor: exact file-name match only
  explorer.exe
  msedge.exe

[file name · third-party processes] (type=0x3ec) two-factor: file name + cert subject (1005)
  kwsprotect64.exe   # Kingsoft Antivirus
  360Tray.exe        # 360 Safeguard
  ...

[certificate subject] (type=0x3ed) third-party signers (paired with 1004 file name)
  珠海市君天电子科技有限公司   # Zhuhai Juntian Electronics (Kingsoft Network / Cheetah Mobile)
  Beijing Kingsoft Security software Co.,Ltd
  Beijing Qihu Technology Co., Ltd.
  ...
```

---

## How it works

```
HKLM\SYSTEM\CurrentControlSet\Services\UCPD\DR  (value "0000", base64)
        │  base64 decode
        ▼
   a data-container PE (single .rdata section + Authenticode signature)
        │  extract .rdata section
        ▼
   [type 4B][len 4B][key 32B][ciphertext len B]
        │  Unicorn emulation of sub_140006438 (SHA512 stream cipher)
        ▼
   decrypted TLV whitelist → path prefixes / file names / cert subjects
```

- The whole config is signed by **Microsoft Corporation** (Code Signing PCA 2024) — anti-forgery.
- The ciphertext is encrypted with a **custom SHA512 stream cipher** — anti-tampering.

---

## Notes

1. **Function / IAT addresses** (`DECRYPT_FUNC`, `BCRYPT_IAT`) come from static analysis of **UCPD.sys 4.9.0.720417**. If the driver version differs, re-verify these constants with IDA — otherwise decryption will fail or crash.
2. Reading the `UCPD\DR` registry key may requires **administrator privileges**; without them use `--offline` (requires an existing `DR_0000.bin`).
3. The path prefixes / file names / cert subjects form an **allowlist** (deny by default, allow listed entries); see `ucpd-analysis.md` §7 for the evidence.
