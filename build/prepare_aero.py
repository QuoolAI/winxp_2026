#!/usr/bin/env python3
"""Prepare native media that packs the XP25 Aero visual style.

The media carries the generated style tree (components/aero/generate.py), the
reference copies of shell/themes/{inc,themeldr,packthem} that the build VM's
C:\\nt must match byte for byte, and build/native-aero-build.cmd. In the build
VM the driver builds themeldr and packthem from that source, packs the style
without signing (packthem -d) and parses the packed file again (packthem -p).
Signing happens on the host with the XP25 key (build/vstyle_sign.py).

usage: prepare_aero.py --output .work/<fresh>"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / 'Source/XPSP1/NT'
SOURCE_DIRS = ('shell/themes/inc', 'shell/themes/themeldr', 'shell/themes/packthem')


def crlf(lines):
    return ''.join(line + '\r\n' for line in lines).encode('latin-1')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    if not out.is_relative_to(ROOT / '.work'):
        parser.error('private .work/ output required')
    out.mkdir(parents=True, exist_ok=False)
    media = out / 'media'
    sys.path.insert(0, str(ROOT / 'components/aero'))
    import generate
    style, _ = generate.generate(media / 'theme')
    originals = []
    for d in SOURCE_DIRS:
        for f in sorted((REFERENCE / d).iterdir()):
            if f.is_file():
                rel = f.relative_to(REFERENCE).as_posix()
                (media / 'original' / rel).parent.mkdir(parents=True, exist_ok=True)
                (media / 'original' / rel).write_bytes(f.read_bytes())
                originals.append(rel.replace('/', '\\'))
    (media / 'originals.txt').write_bytes(crlf(originals))
    (media / 'build.cmd').write_bytes((ROOT / 'build/native-aero-build.cmd').read_bytes()
                                      .replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
    theme_files = {p.relative_to(media / 'theme').as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in sorted((media / 'theme').rglob('*')) if p.is_file()}
    iso = out / 'native-aero.iso'
    command = ['xorriso', '-as', 'mkisofs', '-quiet', '-iso-level', '3', '-J', '-R', '-V', 'XP25AERO', '-o', str(iso), str(media)]
    subprocess.run(command, check=True)
    record = {'source_dirs': list(SOURCE_DIRS), 'originals': len(originals), 'theme_files': theme_files, 'command': command,
              'iso_sha256': hashlib.sha256(iso.read_bytes()).hexdigest(),
              'scope': 'packthem and themeldr built from the reference tree in the build VM copy; the style packed unsigned; Source/ unchanged.'}
    (out / 'manifest.json').write_text(json.dumps(record, indent=1) + '\n')
    print(iso)


if __name__ == '__main__':
    main()
