#!/usr/bin/env python3
"""Stage QuoolAI and the pinned Start-menu Help redirect in a private overlay."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from install_branding_overlay import lab, sha, verify_pair
from pe_resources import Resources, strings
from prepare_branding import string_replace

ROOT = Path(__file__).resolve().parents[1]
EXPLORER_HASH = 'e41a66db4f35752f50ffa9fe4fd3ce3e05cef7d8d9b32d65f6007762be85b640'
RESOURCE = (6, 46, 1033)
HELP_STRING = 732
EXPECTED = 'XP25Help.exe'
REPLACEMENT = r'C:\WINDOWS\QuoolAI.exe'


def prepare(base, expected, binary, output, mp_kernel=None, mp_hal=None, roots=None):
    if not output.is_relative_to(ROOT / '.work') or '.work' not in base.parts:
        raise ValueError('private .work image and output required')
    if base.stat().st_mode & 0o222 or sha(base) != expected:
        raise ValueError('base image must be frozen and match its expected SHA-256')
    if not binary.is_relative_to(ROOT / '.work'):
        raise ValueError('use a build output under the QuoolAI worktree .work directory')
    report = json.loads((binary.parent / 'build.json').read_text())
    if sha(binary) != report['targets']['QuoolAI.exe']['sha256']:
        raise ValueError('executable must match the import-checked build')
    if bool(mp_kernel) != bool(mp_hal):
        raise ValueError('an MP kernel and HAL must be supplied as a pair')
    if bool(report.get('https')) != bool(roots):
        raise ValueError('a TLS build requires its CA bundle')
    if roots and (not roots.is_relative_to(ROOT/'.work') or roots.stat().st_size > 1024*1024):
        raise ValueError('expected a local PEM trust bundle')
    output.mkdir(parents=True, exist_ok=False)
    disk = output / 'disk.qcow2'
    before = Path.cwd()
    records = {}
    try:
        os.chdir(output)
        lab.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', base, disk])
        with lab.partition(disk, True) as partition:
            original = lab.run(['ntfscat', partition, '/WINDOWS/explorer.exe'])
            if hashlib.sha256(original).hexdigest() != EXPLORER_HASH:
                raise ValueError('Explorer does not match the audited XP25 Help build')
            old, patched = output / 'explorer-before.exe', output / 'explorer-quoolai.exe'
            old.write_bytes(original)
            resource = Resources(old)
            original_strings = strings(resource.entries[RESOURCE]['data'])
            string_replace(resource, HELP_STRING, EXPECTED, REPLACEMENT)
            resource.write(patched)
            verify_pair(old, patched, [list(RESOURCE)])
            updated_strings = strings(Resources(patched).entries[RESOURCE]['data'])
            if [i for i, pair in enumerate(zip(original_strings, updated_strings)) if pair[0] != pair[1]] != [HELP_STRING % 16]:
                raise ValueError('unexpected change in the Help string table')
            staged = {'/WINDOWS/QuoolAI.exe': binary, '/WINDOWS/explorer.exe': patched,
                      '/xp25/quoolai-explorer-before.exe': old}
            startup = output / 'QuoolAI.cmd'
            startup.write_bytes(b'@echo off\r\nstart "" "%SystemRoot%\\QuoolAI.exe" --resident\r\n')
            staged['/Documents and Settings/All Users/Start Menu/Programs/Startup/QuoolAI.cmd'] = startup
            if roots:
                license_file = binary.parent/'QuoolAI-TLS-LICENSE.txt'
                if sha(license_file) != report['https']['license_sha256']:
                    raise ValueError('TLS license does not match the build')
                staged['/WINDOWS/QuoolAI-roots.pem'] = roots
                staged['/WINDOWS/QuoolAI-TLS-LICENSE.txt'] = license_file
            if mp_kernel:
                staged['/WINDOWS/system32/xp25krnl.exe'] = mp_kernel
                staged['/WINDOWS/system32/xp25hal.dll'] = mp_hal
            for target, source in staged.items():
                if '.work' not in source.parts:
                    raise ValueError('private .work input required')
                lab.run(['ntfscp', '-t', partition, source, target])
                actual = hashlib.sha256(lab.run(['ntfscat', partition, target])).hexdigest()
                if actual != sha(source):
                    raise ValueError('staged guest readback mismatch: ' + target)
                records[target] = actual
        (output / 'image-check.log').write_bytes(lab.run(['qemu-img', 'check', disk]))
        disk.chmod(0o444)
    finally:
        os.chdir(before)
    result = {'status': 'staged', 'base': str(base), 'base_sha256': expected,
              'explorer_help': {'id': HELP_STRING, 'from': EXPECTED, 'to': REPLACEMENT},
              'guest_files': records, 'disk_sha256': sha(disk)}
    (output / 'image.json').write_text(json.dumps(result, indent=2) + '\n')
    return disk


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('base', 'binary', 'output', 'mp-kernel', 'mp-hal'):
        p.add_argument('--' + arg, required=arg not in ('mp-kernel', 'mp-hal'), type=Path)
    p.add_argument('--sha256', required=True)
    p.add_argument('--roots', type=Path)
    a = p.parse_args()
    print(prepare(a.base.resolve(), a.sha256, a.binary.resolve(), a.output.resolve(),
                  a.mp_kernel.resolve() if a.mp_kernel else None, a.mp_hal.resolve() if a.mp_hal else None,
                  a.roots.resolve() if a.roots else None))
