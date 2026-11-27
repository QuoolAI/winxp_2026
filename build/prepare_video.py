#!/usr/bin/env python3
"""Prepare a native control/candidate build of Microsoft's NT 5.1 x86 VGA miniport.

Only the controller-capability palette patch is applied in the disposable build
copy. All miniport sources are compared byte-for-byte with the reference first.
The same native build produces control and candidate binaries/PDBs for comparison.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

import cve_source

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / 'Source/XPSP1/NT'
DIRECTORY = 'drivers/video/ms/vga/mini'
PATCHES = ROOT / 'components/display'


def patched_source():
    manifest = json.loads((PATCHES / 'patches.json').read_text())
    relative = manifest['source']
    original = (REFERENCE / relative).read_bytes()
    if hashlib.sha256(original).hexdigest() != manifest['original_sha256']:
        raise ValueError('the VGA source is not the recorded original')
    hunks = cve_source.parse_patch((PATCHES / manifest['patch']).read_text())
    if set(hunks) != {relative}:
        raise ValueError('the VGA patch may change only its recorded source file')
    patched = cve_source.apply_hunks(original.decode('latin1'), hunks[relative], relative).encode('latin1')
    return relative, original, patched


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    if not out.is_relative_to(ROOT / '.work') or out.exists():
        parser.error('a fresh private .work/ output is required')
    relative, original, patched = patched_source()
    media = out / 'media'
    originals = {}
    files = list((REFERENCE / DIRECTORY).glob('*')) + list((REFERENCE / DIRECTORY / 'i386').glob('*'))
    for file in sorted(f for f in files if f.is_file()):
        name = file.relative_to(REFERENCE).as_posix()
        target = media / 'original' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        data = file.read_bytes()
        target.write_bytes(data)
        originals[name] = hashlib.sha256(data).hexdigest()
    target = media / 'patched' / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(patched)
    for filename, lines in [('originals.txt', list(originals)), ('files.txt', [relative])]:
        (media / filename).write_bytes(''.join(line.replace('/', '\\') + '\r\n' for line in lines).encode())
    (media / 'build.cmd').write_bytes((ROOT / 'build/native-video-build.cmd').read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
    iso = out / 'native-video.iso'
    command = ['xorriso', '-as', 'mkisofs', '-quiet', '-iso-level', '3', '-J', '-R', '-V', 'XP25VIDEO', '-o', str(iso), str(media)]
    subprocess.run(command, check=True)
    record = {'originals': originals, 'source': relative, 'original_sha256': hashlib.sha256(original).hexdigest(),
              'candidate_source_sha256': hashlib.sha256(patched).hexdigest(), 'command': command,
              'iso_sha256': hashlib.sha256(iso.read_bytes()).hexdigest(), 'target': 'NT 5.1 x86 VGA miniport only'}
    (out / 'manifest.json').write_text(json.dumps(record, indent=2) + '\n')
    print(iso)


if __name__ == '__main__':
    main()
