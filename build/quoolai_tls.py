"""Prepare the pinned Mbed TLS 3.6.8 LTS source release for NT 5.1 x86."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SHA256 = 'bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b'


def prepare(archive, toolchain, output):
    if not output.is_relative_to(ROOT/'.work') or hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise ValueError('use the pinned upstream release and private build directory')
    output.mkdir(parents=True, exist_ok=False)
    with tarfile.open(archive) as tar:
        tar.extractall(output, filter='data')
    source = output/'mbedtls-3.6.8'
    config = source/'include/mbedtls/mbedtls_config.h'
    text = config.read_text()
    for flag in ('MBEDTLS_ENTROPY_HARDWARE_ALT', 'MBEDTLS_NO_PLATFORM_ENTROPY'):
        text = text.replace('//#define '+flag, '#define '+flag)
    config.write_text(text)
    # The upstream fallback NUL-terminates the result on this older CRT.
    platform = source/'library/platform.c'
    platform.write_text(platform.read_text().replace('#if defined(_TRUNCATE)',
        '#if defined(_TRUNCATE) && _WIN32_WINNT >= 0x0600'))
    command = ['make','-j3','-C',str(source/'library'), 'CC='+str(toolchain/'i686-w64-mingw32-gcc-posix'),
               'AR='+str(toolchain/'i686-w64-mingw32-ar'),
               'CFLAGS=-Os -D_WIN32_WINNT=0x0501 -DWINVER=0x0501 -fno-stack-protector -ffunction-sections -fdata-sections',
               'static']
    with (output/'build.log').open('w') as log:
        print(command, file=log, flush=True)
        subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True)
    print(source)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('archive', 'toolchain', 'output'):
        parser.add_argument('--'+arg, type=Path, required=True)
    args = parser.parse_args()
    prepare(args.archive.resolve(), args.toolchain.resolve(), args.output.resolve())
