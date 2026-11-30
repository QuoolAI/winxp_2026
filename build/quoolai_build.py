#!/usr/bin/env python3
"""Build QuoolAI and the independent guest probe as NT 5.1 x86 PE files."""
import argparse
import json
import subprocess
from pathlib import Path

import ai_build

ROOT = Path(__file__).resolve().parents[1]
COMPONENT = ROOT / 'components/quoolai'
SHARED = ROOT / 'components/xp25-agent/runtime'


def icon(path):
    from PIL import Image, ImageDraw
    images = []
    for size in (16, 32, 48):
        image = Image.new('RGBA', (96, 96))
        draw = ImageDraw.Draw(image)
        draw.ellipse((4, 4, 91, 91), fill='#2459a9', outline='#12376f', width=5)
        draw.arc((28, 20, 69, 57), 185, 447, fill='white', width=9)
        draw.line((48, 53, 48, 61), fill='white', width=9)
        draw.ellipse((43, 68, 53, 78), fill='white')
        images.append(image.resize((size, size), Image.Resampling.LANCZOS))
    path.write_bytes(ai_build.dib_icon(images))


def build(toolchain, guest_modules, output, tls=None):
    if not output.is_relative_to(ROOT / '.work'):
        raise ValueError('build output must be under .work/')
    output.mkdir(parents=True, exist_ok=False)
    ai_build.GUEST_MODULES = guest_modules
    cc, windres, objdump = (str(toolchain / ('i686-w64-mingw32-' + name))
                            for name in ('gcc-posix', 'windres', 'objdump'))
    commands = []
    report = {'commands': commands, 'guest_modules': str(guest_modules),
              'compiler_sha256': ai_build.digest(cc), 'targets': {}}

    def run(command):
        args = list(map(str, command))
        commands.append(args)
        with (output / 'build.log').open('a') as log:
            subprocess.run(args, cwd=output, stdout=log, stderr=subprocess.STDOUT, check=True)

    icon(output / 'quoolai.ico')
    resource = output / 'resource.o'
    entry = ROOT / 'build/ai_mingw_entry.c'
    flags = ['-std=gnu89', '-Os', '-Wall', '-Wextra', '-Werror', '-D_WIN32_WINNT=0x0501',
             '-DWINVER=0x0501', '-D_WIN32_IE=0x0600', '-DUNICODE', '-D_UNICODE',
             '-fno-stack-protector', '-fno-asynchronous-unwind-tables']
    run([windres, '--preprocessor', cc, '--preprocessor-arg=-E', '--preprocessor-arg=-xc-header',
         '--preprocessor-arg=-DRC_INVOKED', '-I', output, '-I', COMPONENT, '-i',
         COMPONENT / 'quoolai.rc', '-o', resource])
    targets = {
        'QuoolAI.exe': ([COMPONENT / (name + '.c') for name in ('main', 'target', 'context', 'provider', 'caption', 'accessibility')] +
                        [SHARED / (name + '.c') for name in ('xp25_base', 'xp25_json')],
                        ['oleacc', 'oleaut32', 'ole32', 'uuid', 'uxtheme', 'gdi32', 'shell32', 'comctl32', 'winhttp', 'psapi', 'version', 'advapi32'], [resource]),
        'quool_probe.exe': ([ROOT / 'tests/guest/quool_probe.c', ROOT / 'tests/guest/quool_frames.c'], ['psapi', 'advapi32', 'gdi32', 'shell32', 'ws2_32'], [])
    }
    if tls:
        if not tls.is_relative_to(ROOT/'.work'):
            raise ValueError('build TLS in a private .work copy')
        (output/'QuoolAI-TLS-LICENSE.txt').write_bytes((tls/'LICENSE').read_bytes())
        report['https'] = {'implementation': 'Mbed TLS', 'license_sha256': ai_build.digest(tls/'LICENSE')}
        flags.extend(['-DQUOOL_MBEDTLS', '-I', str(tls/'include'), '-ffunction-sections', '-fdata-sections'])
        targets['QuoolAI.exe'][0].extend([COMPONENT/'tls.c',COMPONENT/'http_response.c'])
        targets['QuoolAI.exe'][1].extend(['mbedtls','mbedx509','mbedcrypto','ws2_32','advapi32','mingwex','mingw32'])
        flags.extend(['-L', str(tls/'library'), '-Wl,--gc-sections'])
    try:
        for name, (sources, libraries, resources) in targets.items():
            binary = output / name
            run([cc, *flags, '-nostdlib', '-nostartfiles', '-mwindows', '-Wl,--entry,_XP25MingwEntry@0',
                 '-Wl,--major-os-version,5,--minor-os-version,1',
                 '-Wl,--major-subsystem-version,5,--minor-subsystem-version,1',
                 '-Wl,--no-insert-timestamp,--disable-dynamicbase,--nxcompat', '-o', binary,
                 entry, *sources, *resources, *('-l' + lib for lib in libraries),
                 '-luser32', '-lkernel32', '-lmsvcrt', '-lgcc', '-lkernel32'])
            report['targets'][name] = {'sha256': ai_build.digest(binary),
                                       'imports': ai_build.verify(objdump, binary, {})}
    finally:
        (output / 'build.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('toolchain', 'guest-modules', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--tls', type=Path)
    args = parser.parse_args()
    build(args.toolchain.resolve(), args.guest_modules.resolve(), args.output.resolve(),
          args.tls.resolve() if args.tls else None)
