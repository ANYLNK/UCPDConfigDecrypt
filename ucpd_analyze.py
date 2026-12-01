#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""UCPD.sys whitelist extractor: registry base64 -> decode -> Unicorn decrypt -> TLV parse.

Usage: python ucpd_analyze.py [--offline|--decode-only|--dump|--strings]
See README.md / README.en.md for details.
"""

import argparse
import base64
import hashlib
import os
import re
import struct
import sys

# ---- Constants from static analysis of UCPD.sys 4.9.0.720417 ----
IMAGE_BASE    = 0x140000000
DECRYPT_FUNC  = 0x140006438     # sub_140006438 = DecryptData (SHA512 stream cipher)
KEY_OFFSET    = 8               # key offset inside the config blob (32 bytes)
CIPHER_OFFSET = 40              # ciphertext offset inside the config blob
RDATA_NAME    = b'.rdata'

BCRYPT_IAT = {
    0x14002c0f8: 'BCryptOpenAlgorithmProvider',
    0x14002c0f0: 'BCryptGetProperty',
    0x14002c0e0: 'BCryptCreateHash',
    0x14002c0d8: 'BCryptHashData',
    0x14002c0d0: 'BCryptFinishHash',
    0x14002c100: 'BCryptDestroyHash',
    0x14002c0e8: 'BCryptCloseAlgorithmProvider',
}

GROUP_INFO = {
    0x3ea: ('path prefix', 'matched by install directory (e.g. \\kingsoft\\)'),
    0x3eb: ('file name (Microsoft)', 'single-factor: exact name match only'),
    0x3ec: ('file name (third-party)', 'two-factor: name + cert subject (1005)'),
    0x3ed: ('cert subject', 'third-party signers (paired with 1004 file name)'),
    0x3ee: ('leaf', 'wide string / binary'),
}

VENDOR_HINT = {
    'safemon': '360 Safeguard', 'kingsoft': 'Kingsoft', 'opera': 'Opera',
    'QQBrowser': 'QQ Browser', '2345Soft': '2345', 'LuDaShi': 'LuDaShi',
    'ComputerZ': 'Lenovo PC Manager', 'LenovoUtil': 'Lenovo', '360Tray': '360 Safeguard',
    'kwsprotect64': 'Kingsoft', 'kxescore': 'Kingsoft', 'ksyshelper64': 'Kingsoft',
    'kfixlaunch64': 'Kingsoft', '2345SFGuard64': '2345 Safeguard',
}


def parse_pe(blob):
    """Return [(name, vsize, vaddr, rawsz, rawptr)]"""
    if blob[:2] != b'MZ':
        raise ValueError('not a PE (missing MZ header)')
    e_lfanew = struct.unpack_from('<I', blob, 0x3C)[0]
    if blob[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
        raise ValueError('not a PE (missing PE signature)')
    nsect = struct.unpack_from('<H', blob, e_lfanew + 6)[0]
    opt = e_lfanew + 24
    numdir = struct.unpack_from('<I', blob, opt + 108)[0]
    sec_off = opt + 112 + numdir * 8
    sections = []
    for s in range(nsect):
        off = sec_off + s * 40
        name = blob[off:off + 8].rstrip(b'\x00').decode('ascii', 'replace')
        vsize = struct.unpack_from('<I', blob, off + 8)[0]
        vaddr = struct.unpack_from('<I', blob, off + 12)[0]
        rawsz = struct.unpack_from('<I', blob, off + 16)[0]
        rawptr = struct.unpack_from('<I', blob, off + 20)[0]
        sections.append((name, vsize, vaddr, rawsz, rawptr))
    return sections


def find_rdata_section(blob):
    for name, vsize, _vaddr, _rawsz, rawptr in parse_pe(blob):
        if name == RDATA_NAME.decode():
            return rawptr, vsize
    raise ValueError('.rdata section not found')


def extract_config(blob):
    """Return (cfg_type, cfg_len, key, ciphertext) from the decoded PE."""
    rawptr, vsize = find_rdata_section(blob)
    config = blob[rawptr:rawptr + vsize]
    if len(config) < CIPHER_OFFSET:
        raise ValueError('.rdata config too short')
    cfg_type = struct.unpack_from('<I', config, 0)[0]
    cfg_len = struct.unpack_from('<I', config, 4)[0]
    key = config[KEY_OFFSET:KEY_OFFSET + 32]
    ciphertext = config[CIPHER_OFFSET:CIPHER_OFFSET + cfg_len]
    if len(ciphertext) != cfg_len:
        raise ValueError('ciphertext length mismatch: declared %d, got %d' % (cfg_len, len(ciphertext)))
    return cfg_type, cfg_len, key, ciphertext


def read_registry_config():
    """Read the base64 value under HKLM\\SYSTEM\\CurrentControlSet\\Services\\UCPD\\DR -> (name, b64)."""
    import winreg
    key = winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE,
        r'SYSTEM\CurrentControlSet\Services\UCPD\DR', 0, winreg.KEY_READ)
    try:
        nsub, nval, _ = winreg.QueryInfoKey(key)
        if nval == 0:
            raise ValueError('no value under UCPD\\DR (admin rights required, or key absent)')
        name, data, typ = winreg.EnumValue(key, 0)
        if isinstance(data, bytes):
            raw = data
        elif isinstance(data, str):
            raw = data.encode('ascii')
        else:
            raise ValueError('unexpected value type %d' % typ)
        b64 = raw.replace(b'\r', b'').replace(b'\n', b'').replace(b' ', b'').replace(b'\x00', b'')
        return name, b64
    finally:
        winreg.CloseKey(key)


def decrypt_config(driver_path, key, ciphertext):
    """Decrypt via Unicorn emulation of sub_140006438; return plaintext bytes."""
    try:
        import pefile
        from unicorn import (Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_ALL,
                             UC_HOOK_CODE, UC_HOOK_MEM_FETCH_UNMAPPED, UcError)
        from unicorn.x86_const import (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8,
                                       UC_X86_REG_R9, UC_X86_REG_RSP, UC_X86_REG_RIP,
                                       UC_X86_REG_RAX)
    except ImportError as e:
        sys.exit('missing dependency: %s. Run `pip install pefile unicorn capstone`' % e)

    data = open(driver_path, 'rb').read()
    pe = pefile.PE(driver_path)

    STACK_BASE = 0x100000000
    STACK_SIZE = 0x200000
    DATA_BASE = 0x200000000
    STUB_BASE = 0x300000000
    STUB_STEP = 0x1000
    CIPHER_ADDR = DATA_BASE
    KEY_ADDR = DATA_BASE + 0x4000
    cipher_len = len(ciphertext)

    uc = Uc(UC_ARCH_X86, UC_MODE_64)

    uc.mem_map(IMAGE_BASE, pe.OPTIONAL_HEADER.SizeOfImage, UC_PROT_ALL)
    uc.mem_write(IMAGE_BASE, data[:0x1000])
    for s in pe.sections:
        if s.SizeOfRawData:
            uc.mem_write(IMAGE_BASE + s.VirtualAddress,
                         data[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])

    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    uc.mem_map(DATA_BASE, 0x10000, UC_PROT_ALL)
    uc.mem_write(CIPHER_ADDR, ciphertext)
    uc.mem_write(KEY_ADDR, key)
    uc.mem_map(STUB_BASE, 0x10000, UC_PROT_ALL)

    stub_name = {}
    for i, (iat_addr, name) in enumerate(BCRYPT_IAT.items()):
        stub = STUB_BASE + i * STUB_STEP
        uc.mem_write(iat_addr, struct.pack('<Q', stub))
        stub_name[stub] = name

    hash_objs = {}
    alg_ctr = [0x100]
    hash_ctr = [0x200]

    def read_wstr(a, n=128):
        return uc.mem_read(a, n).decode('utf-16-le', 'replace').split('\x00')[0]

    def hook_code(uc, addr, size, user):
        if addr not in stub_name:
            return
        name = stub_name[addr]
        rcx = uc.reg_read(UC_X86_REG_RCX)
        rdx = uc.reg_read(UC_X86_REG_RDX)
        r8 = uc.reg_read(UC_X86_REG_R8)
        rsp = uc.reg_read(UC_X86_REG_RSP)
        ret = 0
        # Emulate the BCrypt SHA512 call sequence with hashlib.
        if name == 'BCryptOpenAlgorithmProvider':
            alg = alg_ctr[0]
            alg_ctr[0] += 1
            uc.mem_write(rcx, struct.pack('<Q', alg))
        elif name == 'BCryptGetProperty':
            if read_wstr(rdx) == 'HashDigestLength':
                uc.mem_write(r8, struct.pack('<I', 64))          # SHA512 digest length
                pcb = struct.unpack('<Q', uc.mem_read(rsp + 0x28, 8))[0]
                uc.mem_write(pcb, struct.pack('<I', 4))
        elif name == 'BCryptCreateHash':
            h = hash_ctr[0]
            hash_ctr[0] += 1
            uc.mem_write(rdx, struct.pack('<Q', h))
            hash_objs[h] = hashlib.sha512()
        elif name == 'BCryptHashData':
            hash_objs[rcx].update(uc.mem_read(rdx, r8))
        elif name == 'BCryptFinishHash':
            uc.mem_write(rdx, hash_objs[rcx].digest()[:r8])
        elif name == 'BCryptDestroyHash':
            hash_objs.pop(rcx, None)
        elif name == 'BCryptCloseAlgorithmProvider':
            pass
        ra = struct.unpack('<Q', uc.mem_read(rsp, 8))[0]
        uc.reg_write(UC_X86_REG_RSP, rsp + 8)
        uc.reg_write(UC_X86_REG_RIP, ra)
        uc.reg_write(UC_X86_REG_RAX, ret)

    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED,
                lambda uc, a, addr, s, v, u: (print('[UNMAPPED FETCH] 0x%x' % addr), False)[1])

    # Call sub_140006438(cipher, len, key, 32)
    END_ADDR = STACK_BASE + STACK_SIZE - 0x1000
    rsp = STACK_BASE + STACK_SIZE - 0x10000
    uc.mem_write(rsp, struct.pack('<Q', END_ADDR))
    uc.reg_write(UC_X86_REG_RSP, rsp)
    uc.reg_write(UC_X86_REG_RCX, CIPHER_ADDR)
    uc.reg_write(UC_X86_REG_RDX, cipher_len)
    uc.reg_write(UC_X86_REG_R8, KEY_ADDR)
    uc.reg_write(UC_X86_REG_R9, 32)
    uc.reg_write(UC_X86_REG_RIP, DECRYPT_FUNC)

    try:
        uc.emu_start(DECRYPT_FUNC, END_ADDR, timeout=0, count=0)
    except UcError as e:
        sys.exit('emulation failed: %s' % e)

    return bytes(uc.mem_read(CIPHER_ADDR, cipher_len))


def read_wide(blob):
    """Decode as UTF-16LE; return None if not printable (binary)."""
    if not blob or len(blob) % 2 != 0:
        return None
    try:
        s = blob.decode('utf-16-le').rstrip('\x00')
    except UnicodeDecodeError:
        return None
    if s and all(c.isprintable() for c in s):
        return s
    return None


def parse_tlv_entries(blob):
    """Parse one TLV layer: [(type, unk, len, payload)] or None."""
    if len(blob) < 4:
        return None
    cnt = struct.unpack_from('<I', blob, 0)[0]
    if not (1 <= cnt <= 0x3e7):
        return None
    off = 4
    entries = []
    for _ in range(cnt):
        if off + 12 > len(blob):
            return None
        typ = struct.unpack_from('<I', blob, off)[0]
        unk = struct.unpack_from('<I', blob, off + 4)[0]
        ln = struct.unpack_from('<I', blob, off + 8)[0]
        if off + 12 + ln > len(blob):
            return None
        entries.append((typ, unk, ln, blob[off + 12:off + 12 + ln]))
        off += 12 + ln
    return entries


def parse_whitelist(decrypted):
    """Return {type: [str]} from the decrypted config."""
    groups = {}
    top = parse_tlv_entries(decrypted)
    if not top:
        return groups
    for typ, _unk, _ln, payload in top:
        if typ != 1:
            continue
        for styp, _sunk, _sln, spayload in parse_tlv_entries(payload) or []:
            items = []
            for _ltyp, _lunk, _lln, lpayload in parse_tlv_entries(spayload) or []:
                s = read_wide(lpayload)
                items.append(s if s is not None else lpayload.hex())
            groups[styp] = items
    return groups


def dump_hex(blob):
    for i in range(0, len(blob), 16):
        chunk = blob[i:i + 16]
        hexs = ' '.join('%02x' % b for b in chunk)
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print('%04x  %-47s  %s' % (i, hexs, asc))


def print_whitelist(groups):
    if not groups:
        print('(no whitelist groups parsed)')
        return
    for typ in sorted(groups):
        label, desc = GROUP_INFO.get(typ, ('unknown 0x%x' % typ, ''))
        print('\n[%s] (type=0x%x) %s' % (label, typ, desc))
        for item in groups[typ]:
            hint = next((v for k, v in VENDOR_HINT.items() if k.lower() in item.lower()), '')
            print('  %s%s' % (item, ('  # ' + hint) if hint else ''))


def extract_strings(path, minlen=4):
    data = open(path, 'rb').read()
    ascii_re = re.compile(rb'[\x20-\x7e]{%d,}' % minlen)
    utf16_re = re.compile(rb'(?:[\x20-\x7e]\x00){%d,}' % minlen)
    out = []
    for m in ascii_re.finditer(data):
        out.append((m.start(), 'A', m.group().decode('ascii', 'replace')))
    for m in utf16_re.finditer(data):
        out.append((m.start(), 'W', m.group().decode('utf-16-le', 'replace')))
    out.sort()
    return out


def main():
    ap = argparse.ArgumentParser(description='UCPD.sys whitelist extractor')
    ap.add_argument('--offline', action='store_true', help='use local DR_0000.bin instead of the registry')
    ap.add_argument('--decode-only', action='store_true', help='base64-decode only, skip decryption')
    ap.add_argument('--dump', action='store_true', help='hex-dump the .rdata section only')
    ap.add_argument('--strings', action='store_true', help='extract strings from UCPD.sys')
    ap.add_argument('--outdir', default=r'C:\Users\anyln\analysis\UCPD', help='output directory')
    ap.add_argument('--driver', default=r'C:\Users\anyln\analysis\UCPD\UCPD.sys', help='driver file path')
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    dr_bin = os.path.join(args.outdir, 'DR_0000.bin')
    dec_bin = os.path.join(args.outdir, 'decrypted_config.bin')

    if args.strings:
        ss = extract_strings(args.driver)
        print('total strings: %d' % len(ss))
        for off, typ, s in ss:
            print('%08x [%s] %s' % (off, typ, s))
        return

    if args.offline:
        if not os.path.exists(dr_bin):
            sys.exit('%s not found; run once without --offline to create it' % dr_bin)
        blob = open(dr_bin, 'rb').read()
        print('using local %s (%d bytes)' % (dr_bin, len(blob)))
    else:
        name, b64 = read_registry_config()
        blob = base64.b64decode(b64)
        with open(dr_bin, 'wb') as f:
            f.write(blob)
        print('registry value %r: base64 %d chars -> decoded %d bytes' % (name, len(b64), len(blob)))
        print('SHA256 = %s' % hashlib.sha256(blob).hexdigest().upper())
        print('saved %s' % dr_bin)

    cfg_type, cfg_len, key, ciphertext = extract_config(blob)
    print('config type=0x%x, cipher len=%d, key=%s' % (cfg_type, cfg_len, key.hex()))

    if args.dump:
        print('\n=== .rdata section ===')
        dump_hex(blob)
        return

    if args.decode_only:
        print('\ndecoded (not decrypted). drop --decode-only to decrypt and parse the whitelist.')
        return

    print('decrypting (Unicorn emulation of sub_%x)...' % DECRYPT_FUNC)
    plain = decrypt_config(args.driver, key, ciphertext)
    with open(dec_bin, 'wb') as f:
        f.write(plain)
    print('decrypted: %d bytes -> %s' % (len(plain), dec_bin))

    groups = parse_whitelist(plain)
    print('\n========== UCPD trusted whitelist ==========')
    print_whitelist(groups)


if __name__ == '__main__':
    main()
