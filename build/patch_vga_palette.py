#!/usr/bin/env python3
"""Apply the source-equivalent VGA palette capability fix to one recorded SP3 miniport.

No driver replacement/detour or new imports. Change 16 bytes in InitializeModeTable
plus the PE checksum. The old decision uses the mode's VGA timing bit; the new
one uses InfoBlock->Capabilities & VBE_CAP_NOT_VGA. The sole consumer of the stored
BOOLEAN tests zero/nonzero, so the masked bit value 2 is equivalent to TRUE.

The local LinearModeSupported byte is consumed by this branch and assigned anew
on the next iteration; DEC + JNE preserves the original CMP-zero + JE decision
while making room for the controller pointer load. The exact input hash binds the
stack offsets, register liveness, sole BOOLEAN consumer and local lifetime.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from vstyle_sign import pe_checksum

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_SHA256 = 'b9cfdefcd66aa139f3dc2f967b184669532922563ad5a71769babdc4370d065e'
OFFSET = 0x36b2
ORIGINAL = bytes.fromhex('8a07c0e8052401807dff00884634745d')
PATCHED = bytes.fromhex('8b45e08a400a2402884634fe4dff755d')


def patch(data):
    if hashlib.sha256(data).hexdigest() != EXPECTED_SHA256:
        raise ValueError('not the recorded SP3 VGA miniport; refusing a version-independent code patch')
    if data[OFFSET:OFFSET + len(ORIGINAL)] != ORIGINAL:
        raise ValueError('the recorded capability/linear-mode block does not match')
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe + 4] != b'PE\0\0' or struct.unpack_from('<H', data, pe + 4)[0] != 0x14c:
        raise ValueError('the miniport must be an i386 PE')
    result = bytearray(data)
    result[OFFSET:OFFSET + len(ORIGINAL)] = PATCHED
    checksum, field = pe_checksum(result)
    struct.pack_into('<I', result, field, checksum)
    allowed = set(range(OFFSET, OFFSET + len(ORIGINAL))) | set(range(field, field + 4))
    changed = [i for i, (a, b) in enumerate(zip(data, result)) if a != b]
    assert len(result) == len(data) and set(changed) <= allowed
    return bytes(result), {'original_sha256': EXPECTED_SHA256, 'patched_sha256': hashlib.sha256(result).hexdigest(),
                           'code_offset': hex(OFFSET), 'old_code': ORIGINAL.hex(), 'new_code': PATCHED.hex(),
                           'checksum_offset': hex(field), 'changed_offsets': [hex(i) for i in changed]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    out = a.output.resolve()
    if not out.is_relative_to(ROOT / '.work') or out.exists():
        p.error('a fresh private .work/ output is required')
    data, record = patch(a.input.read_bytes())
    out.mkdir(parents=True)
    (out / 'vga.sys').write_bytes(data)
    (out / 'patch.json').write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
