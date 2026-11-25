#!/usr/bin/env python3
"""Visual-style (.msstyles) signatures for XP25, with an XP25 key.

uxtheme.dll loads a visual style only if it carries a signature that verifies
with the one public key built into it (shell/themes/themeldr/signing.cpp).
XP25 replaces that key in the installed SP3 uxtheme.dll with its own and signs
the styles it trusts (Luna, XP25 Aero) with the matching private key. The
leaked Microsoft private key in the reference tree is never used.

The format, reproduced from signing.cpp and checked against Luna's Microsoft
signature (`verify --reference-key`):
  * SHA-1 over the file from offset 0x130 (the PE header area that may change)
    to the start of the signature, then over the verifier's description string
    "Microsoft Visual Style Signature" in UTF-16LE without terminator (CryptoAPI
    hashes a signature description; the string is a protocol constant here);
  * RSA PKCS#1 v1.5, 1024-bit, stored byte-reversed as CryptoAPI does;
  * tail: 128-byte signature, then {0x84692426, 128, total file size (u64)}.

  vstyle_sign.py keygen --private KEY.pem --public-blob KEY.blob
  vstyle_sign.py sign --private KEY.pem FILE [--output OUT]
  vstyle_sign.py verify (--public-blob KEY.blob | --reference-key) FILE
  vstyle_sign.py patch-uxtheme --input uxtheme.dll --public-blob KEY.blob --output OUT"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ROOT = Path(__file__).resolve().parents[1]
SIGNING_CPP = ROOT / 'Source/XPSP1/NT/shell/themes/themeldr/signing.cpp'
HEADER = 0x130
TAG = 0x84692426
SIG_SIZE = 128
TAIL = struct.Struct('<IIQ')
DESCRIPTION = 'Microsoft Visual Style Signature'.encode('utf-16-le')
CALG_RSA_SIGN = 0x2400


def reference_key():
    """The public key compiled into uxtheme.dll, as signing.cpp spells it (148-byte PUBLICKEYBLOB)."""
    text = SIGNING_CPP.read_text(errors='replace')
    block = text[text.index('s_keyPublic1[]'):]
    block = block[block.index('{') + 1:block.index('}')]
    return bytes(int(x, 16) for x in re.findall(r'0x([0-9A-Fa-f]{2})', block))


def blob_to_key(blob):
    btype, version, _, alg = struct.unpack_from('<BBHI', blob, 0)
    magic, bits, exponent = struct.unpack_from('<4sII', blob, 8)
    if btype != 6 or version != 2 or magic != b'RSA1' or bits != 1024 or len(blob) != 20 + bits // 8:
        raise ValueError('not a 1024-bit RSA PUBLICKEYBLOB')
    return rsa.RSAPublicNumbers(exponent, int.from_bytes(blob[20:], 'little')).public_key()


def key_to_blob(public):
    numbers = public.public_numbers()
    if public.key_size != 1024:
        raise ValueError('uxtheme.dll holds a 1024-bit key: the replacement must be the same size')
    return struct.pack('<BBHI4sII', 6, 2, 0, CALG_RSA_SIGN, b'RSA1', 1024, numbers.e) + numbers.n.to_bytes(128, 'little')


def split(data):
    """(signed body, signature) of a signed style; raises if the tail is not a signature tail."""
    tag, size, total = TAIL.unpack_from(data, len(data) - TAIL.size)
    if tag != TAG or size != SIG_SIZE or total != len(data):
        raise ValueError('no visual-style signature tail')
    return data[:len(data) - TAIL.size - SIG_SIZE], data[len(data) - TAIL.size - SIG_SIZE:len(data) - TAIL.size]


def unsigned(data):
    try:
        return split(data)[0]
    except (ValueError, struct.error):
        return data


def sign(data, private):
    body = unsigned(data)
    signature = private.sign(body[HEADER:] + DESCRIPTION, padding.PKCS1v15(), hashes.SHA1())[::-1]
    return body + signature + TAIL.pack(TAG, SIG_SIZE, len(body) + SIG_SIZE + TAIL.size)


def verify(data, public):
    body, signature = split(data)
    try:
        public.verify(signature[::-1], body[HEADER:] + DESCRIPTION, padding.PKCS1v15(), hashes.SHA1())
        return True
    except InvalidSignature:
        return False


def pe_checksum(data):
    """The PE image checksum (as CheckSumMappedFile computes it), with the checksum field taken as zero."""
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    field = pe + 24 + 64
    buf = bytearray(data)
    buf[field:field + 4] = b'\0\0\0\0'
    if len(buf) & 1:
        buf.append(0)
    total = 0
    for (word,) in struct.iter_unpack('<H', buf):
        total += word
        total = (total & 0xffff) + (total >> 16)
    return ((total & 0xffff) + (total >> 16)) + len(data), field


def patch_uxtheme(data, new_blob):
    """Replace the built-in public key; only those 148 bytes and the PE checksum may change."""
    old = reference_key()
    if len(new_blob) != len(old):
        raise ValueError('replacement key blob must be %d bytes' % len(old))
    if data.count(old) != 1:
        raise ValueError('the reference public key occurs %d times, expected once' % data.count(old))
    at = data.index(old)
    out = bytearray(data)
    out[at:at + len(old)] = new_blob
    checksum, field = pe_checksum(bytes(out))
    out[field:field + 4] = struct.pack('<I', checksum)
    changed = [i for i in range(len(data)) if data[i] != out[i]]
    allowed = set(range(at, at + len(old))) | set(range(field, field + 4))
    if not set(changed) <= allowed:
        raise AssertionError('patch changed bytes outside the key and the checksum')
    return bytes(out), at


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest='cmd', required=True)
    k = sub.add_parser('keygen')
    k.add_argument('--private', type=Path, required=True)
    k.add_argument('--public-blob', type=Path, required=True)
    s = sub.add_parser('sign')
    s.add_argument('--private', type=Path, required=True)
    s.add_argument('file', type=Path)
    s.add_argument('--output', type=Path)
    v = sub.add_parser('verify')
    v.add_argument('--public-blob', type=Path)
    v.add_argument('--reference-key', action='store_true')
    v.add_argument('file', type=Path)
    u = sub.add_parser('patch-uxtheme')
    u.add_argument('--input', type=Path, required=True)
    u.add_argument('--public-blob', type=Path, required=True)
    u.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    if a.cmd == 'keygen':
        if a.private.exists() or a.public_blob.exists():
            p.error('refusing to overwrite an existing key')
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        fd = os.open(a.private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        a.public_blob.write_bytes(key_to_blob(key.public_key()))
        print('public key sha256', hashlib.sha256(a.public_blob.read_bytes()).hexdigest())
    elif a.cmd == 'sign':
        private = serialization.load_pem_private_key(a.private.read_bytes(), None)
        out = sign(a.file.read_bytes(), private)
        if not verify(out, private.public_key()):
            raise SystemExit('signature does not verify')
        (a.output or a.file).write_bytes(out)
        print(hashlib.sha256(out).hexdigest())
    elif a.cmd == 'verify':
        if a.reference_key == bool(a.public_blob):
            p.error('give exactly one of --public-blob and --reference-key')
        public = blob_to_key(reference_key() if a.reference_key else a.public_blob.read_bytes())
        ok = verify(a.file.read_bytes(), public)
        print('valid' if ok else 'INVALID')
        sys.exit(0 if ok else 1)
    elif a.cmd == 'patch-uxtheme':
        out, at = patch_uxtheme(a.input.read_bytes(), a.public_blob.read_bytes())
        a.output.write_bytes(out)
        print('key at file offset %#x; %s' % (at, hashlib.sha256(out).hexdigest()))


if __name__ == '__main__':
    main()
