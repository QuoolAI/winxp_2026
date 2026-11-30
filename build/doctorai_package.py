"""Produce a self-contained private engineering image from a frozen DoctorAI installation."""
import argparse
import json
from pathlib import Path
import subprocess

from install_branding_overlay import sha

ROOT = Path(__file__).resolve().parents[1]


def package(source, output):
    if any(not path.is_relative_to(ROOT / '.work') for path in (source, output)):
        raise ValueError('use private engineering media under .work')
    manifest = json.loads((source.parent / 'image.json').read_text())
    chain = json.loads(subprocess.check_output(['qemu-img', 'info', '--backing-chain', '--output=json', source]))
    paths = [Path(layer['filename']).resolve() for layer in chain]
    if (len(paths) < 2 or paths[1] != Path(manifest['base']).resolve()
            or any(path.stat().st_mode & 0o222 for path in paths)
            or sha(source) != manifest['disk_sha256'] or sha(paths[1]) != manifest['base_sha256']):
        raise ValueError('the installed overlay and frozen parent must match the installation record')
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    disk = output / 'disk.qcow2'
    commands = [
        ['qemu-img', 'convert', '-c', '-f', 'qcow2', '-O', 'qcow2', source, disk],
        ['qemu-img', 'compare', source, disk],
        ['qemu-img', 'check', disk],
    ]
    for command in commands:
        with (output / (command[1] + '.log')).open('wb') as log:
            subprocess.run(command, check=True, stdout=log, stderr=subprocess.STDOUT)
    info = json.loads(subprocess.check_output(['qemu-img', 'info', '--output=json', disk]))
    if 'backing-filename' in info or info['virtual-size'] != chain[0]['virtual-size']:
        raise ValueError('the output must contain the complete guest disk')
    disk.chmod(0o400)
    result = {'disk_sha256': sha(disk), 'files': manifest['files'], 'source': str(source),
              'source_sha256': manifest['disk_sha256'], 'virtual_size': info['virtual-size'],
              'bytes': disk.stat().st_size, 'backing_file': None,
              'commands': [[str(arg) for arg in command] for command in commands]}
    (output / 'image.json').write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    package(args.source.resolve(), args.output.resolve())
