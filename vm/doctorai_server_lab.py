#!/usr/bin/env python3
"""Boot the DoctorAI server in a separate NIC-free KVM guest and check its API."""
import argparse
import json
from pathlib import Path
import subprocess
import time

from aero_visual import sha

ROOT = Path(__file__).resolve().parents[1]


def run(directory):
    if not directory.is_relative_to(ROOT/'.work'):
        raise ValueError('use a private .work server image')
    manifest = json.loads((directory/'media.json').read_text())
    if (not manifest['smoke_test_seed'] or sha(directory/'seed.iso') != manifest['seed_sha256']
            or sha(directory/'base.qcow2') != manifest['base_sha256']):
        raise ValueError('expected the reviewed smoke-test seed and base')
    serial = directory/'server-serial.log'
    if serial.exists():
        raise ValueError('use a fresh server VM')
    command = ['qemu-system-x86_64', '-name', 'DoctorAI-Server-Lab', '-machine', 'q35',
               '-accel', 'kvm', '-cpu', 'host', '-m', '1536', '-smp', '2', '-nic', 'none',
               '-display', 'none', '-monitor', 'none', '-serial', 'file:server-serial.log',
               '-drive', 'file=disk.qcow2,if=virtio,format=qcow2',
               '-drive', 'file=seed.iso,media=cdrom,readonly=on,format=raw', '-no-reboot']
    (directory/'guest-command.json').write_text(json.dumps(command, indent=2)+'\n')
    with (directory/'qemu.log').open('w') as log:
        process = subprocess.Popen(command, cwd=directory, stdout=log, stderr=subprocess.STDOUT)
        try:
            code = process.wait(timeout=480)
        except subprocess.TimeoutExpired:
            process.terminate()
            process.wait(timeout=15)
            raise
    evidence = serial.read_text(errors='replace') if serial.exists() else ''
    status = 'DOCTORAI_SERVER_PASS' in evidence
    poweroff = 'reboot: Power down' in evidence
    if code or not status or not poweroff:
        raise RuntimeError(f'server VM smoke test failed (qemu={code}, marker={status}, poweroff={poweroff})')
    info = subprocess.check_output(['qemu-img', 'check', str(directory/'disk.qcow2')])
    (directory/'image-check.log').write_bytes(info)
    (directory/'disk.qcow2').chmod(0o400)
    (directory/'verified.json').write_text(json.dumps(
        {'private_kvm_guest': True, 'api_transaction': True, 'guest_poweroff': True,
         'disk_sha256': sha(directory/'disk.qcow2')}, indent=2)+'\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory', type=Path)
    run(p.parse_args().directory.resolve())
