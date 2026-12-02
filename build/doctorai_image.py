#!/usr/bin/env python3
"""Install the DoctorAI preview into a private, disposable XP25 overlay."""
import argparse
import hashlib
import json
import os
from pathlib import Path

from install_branding_overlay import lab, sha

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ('DoctorAI.exe', 'DoctorAI.cpl', 'MerlinAI.cpl')


def stage(base, expected, build, out, mp_kernel=None, mp_hal=None):
    if not out.is_relative_to(ROOT / '.work') or not build.is_relative_to(ROOT / '.work'):
        raise ValueError('use private .work output directories')
    if '.work' not in base.parts or base.stat().st_mode & 0o222 or sha(base) != expected:
        raise ValueError('use the verified frozen baseline')
    if bool(mp_kernel) != bool(mp_hal):
        raise ValueError('MP kernel and HAL are a pair')
    verifier = json.loads((build / 'build.json').read_text())['targets']
    files = {name: build/name for name in NATIVE}
    if any(sha(path) != verifier[name]['sha256'] for name, path in files.items()):
        raise ValueError('native build manifest mismatch')
    if mp_kernel:
        if any('.work' not in item.parts or item.stat().st_mode & 0o222 for item in (mp_kernel, mp_hal)):
            raise ValueError('MP inputs must be frozen private build outputs')
        files.update({'xp25krnl.exe': mp_kernel, 'xp25hal.dll': mp_hal})
    out.mkdir(parents=True, exist_ok=False)
    disk = out / 'disk.qcow2'
    old = Path.cwd()
    try:
        os.chdir(out)
        lab.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', base, disk])
        startup = out/'DoctorAI.cmd'
        startup.write_bytes(b'@echo off\r\nstart "" "%SystemRoot%\\system32\\DoctorAI.exe" --serial-feed\r\n')
        startup_path = '/Documents and Settings/All Users/Start Menu/Programs/Startup/DoctorAI.cmd'
        with lab.partition(disk, True) as device:
            lab.run(['ntfscp', '-t', device, startup, startup_path])
            if lab.run(['ntfscat', device, startup_path]) != startup.read_bytes():
                raise ValueError('monitor startup readback mismatch')
            installed = lab.run(['ntfscat', device, '/WINDOWS/system32/MerlinAI.cpl'])
            original_hash = '6c5fda3baa330d32b5c9f5c5d5ed03e143ef861356a75d9bf1e1da82bf12572a'
            installed_hash = hashlib.sha256(installed).hexdigest()
            backup_path = '/xp25/merlin-center-before.cpl'
            if installed_hash == original_hash:
                original = installed
            else:
                # An upgrade starts from a pinned engineering installation. Keep
                # the original archived applet across successive derived images.
                previous = json.loads((base.parent/'image.json').read_text())
                if (previous.get('disk_sha256') != expected or
                        previous.get('files',{}).get('MerlinAI.cpl') != installed_hash):
                    raise ValueError('unexpected installed XP25 Health and Updates applet')
                original = lab.run(['ntfscat',device,backup_path])
                if hashlib.sha256(original).hexdigest() != original_hash:
                    raise ValueError('unexpected original applet backup')
            backup=out/'merlin-center-before.cpl'
            backup.write_bytes(original)
            if installed_hash == original_hash:
                lab.run(['ntfscp','-t',device,backup,backup_path])
            if lab.run(['ntfscat',device,backup_path]) != original:
                raise ValueError('original applet backup readback mismatch')
            for name, path in files.items():
                target = '/WINDOWS/system32/' + name
                lab.run(['ntfscp', '-t', device, path, target])
                if hashlib.sha256(lab.run(['ntfscat', device, target])).hexdigest() != sha(path):
                    raise ValueError('off-line readback mismatch: ' + target)
        (out/'image-check.log').write_bytes(lab.run(['qemu-img', 'check', disk]))
        disk.chmod(0o444)
    finally:
        os.chdir(old)
    manifest = {'base': str(base), 'base_sha256': expected, 'disk_sha256': sha(disk),
                'startup_sha256': sha(startup), 'files': {name: sha(path) for name, path in files.items()}}
    (out/'image.json').write_text(json.dumps(manifest, indent=2) + '\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('base', 'build', 'output', 'mp-kernel', 'mp-hal'):
        p.add_argument('--'+name, required=name not in ('mp-kernel', 'mp-hal'), type=Path)
    p.add_argument('--sha256', required=True)
    a = p.parse_args()
    stage(a.base.resolve(), a.sha256, a.build.resolve(), a.output.resolve(),
          a.mp_kernel.resolve() if a.mp_kernel else None, a.mp_hal.resolve() if a.mp_hal else None)
