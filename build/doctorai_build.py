#!/usr/bin/env python3
"""Cross-build the native NT 5.1 x86 DoctorAI preview and Control Panel entry."""
import argparse
import json
import subprocess
from pathlib import Path

from PIL import Image, ImageDraw
import ai_build

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'components/doctorai'


def icon(output):
    result = []
    for size in (16, 32, 48):
        image = Image.new('RGBA', (96, 96))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((4, 4, 91, 91), 18, fill='#fff9f7', outline='#811616', width=5)
        draw.rectangle((38, 18, 57, 77), fill='#c9252b')
        draw.rectangle((18, 38, 77, 57), fill='#c9252b')
        result.append(image.resize((size, size), Image.Resampling.LANCZOS))
    output.write_bytes(ai_build.dib_icon(result))


def build(toolchain, inventory, out):
    if not out.is_relative_to(ROOT / '.work'):
        raise ValueError('build in a fresh .work directory')
    out.mkdir(parents=True)
    ai_build.GUEST_MODULES = inventory
    commands, targets = [], {}

    def run(*command):
        argv = list(map(str, command))
        commands.append(argv)
        with (out/'build.log').open('a') as log:
            subprocess.run(argv, cwd=out, check=True, stdout=log, stderr=subprocess.STDOUT)

    cc, windres, objdump = [toolchain/('i686-w64-mingw32-' + tool)
                            for tool in ('gcc-posix', 'windres', 'objdump')]
    icon(out/'doctorai.ico')
    resource = out/'resource.o'
    run(windres, '--preprocessor', cc, '--preprocessor-arg=-E', '--preprocessor-arg=-xc-header',
        '--preprocessor-arg=-DRC_INVOKED', '-I', out, '-i', SOURCE/'doctorai.rc', '-o', resource)
    options = ['-std=gnu89', '-Os', '-Wall', '-Wextra', '-Werror', '-D_WIN32_WINNT=0x0501',
               '-DWINVER=0x0501', '-DUNICODE', '-D_UNICODE', '-nostdlib', '-nostartfiles',
               '-Wl,--major-os-version,5,--minor-os-version,1,--major-subsystem-version,5,--minor-subsystem-version,1',
               '-Wl,--no-insert-timestamp,--disable-dynamicbase,--nxcompat', '-fno-asynchronous-unwind-tables',
               '-fno-stack-protector']
    exports = out/'applet.def'
    exports.write_text('EXPORTS\nCPlApplet=CPlApplet@16\n')
    from merlin_build import merlin_icon
    merlin_icon(out/'merlin.ico')
    cpl = ROOT/'components/merlin/cpl'
    center_resources = out/'center.o'
    merged_rc = out/'center.rc'
    merged_rc.write_text((cpl/'cpl.rc').read_text()+'\n'+(SOURCE/'center.rc').read_text())
    run(windres,'--preprocessor',cc,'--preprocessor-arg=-E','--preprocessor-arg=-xc-header',
        '--preprocessor-arg=-DRC_INVOKED','-I',out,'-I',cpl,'-i',merged_rc,'-o',center_resources)
    definitions = {
        'doctor_corpus.exe': ['-mwindows','-Wl,--entry,_XP25MingwEntry@0',ROOT/'build/ai_mingw_entry.c',
            ROOT/'tests/guest/doctor_corpus.c',SOURCE/'review.c',SOURCE/'startup_policy.c',SOURCE/'sensors.c',
            SOURCE/'audit.c',SOURCE/'history.c',SOURCE/'program_trust.c'],
        'doctor_policy_probe.exe': ['-mwindows','-Wl,--entry,_XP25MingwEntry@0',
            ROOT/'build/ai_mingw_entry.c',ROOT/'tests/guest/doctor_policy_probe.c'],
        'DoctorAI.exe': ['-mwindows', '-Wl,--entry,_XP25MingwEntry@0',
                         ROOT/'build/ai_mingw_entry.c', SOURCE/'agent.c', SOURCE/'review.c', SOURCE/'startup_policy.c', SOURCE/'sensors.c', SOURCE/'audit.c', SOURCE/'history.c', SOURCE/'program_trust.c'],
        # Keep the installed CPL preferred addresses across output directories.
        # MinGW's default DLL address depends on the absolute output filename.
        'MerlinAI.cpl': ['-shared','-DXP25_DOCTOR_CENTER','-Wl,--image-base,0x6c840000,--entry,_DllMain@12',exports,
                         cpl/'cpl.c',SOURCE/'center.c'],
        'DoctorAI.cpl': ['-shared', '-Wl,--image-base,0x6d780000,--entry,_DllMain@12', exports, SOURCE/'status.c']
    }
    try:
        for name, args in definitions.items():
            binary = out/name
            run(cc, *options, *args, center_resources if name=='MerlinAI.cpl' else resource, '-o', binary, '-luser32', '-lgdi32',
                '-ladvapi32', '-lcomdlg32', '-lpsapi', '-liphlpapi', '-lshell32', '-lkernel32', '-lmsvcrt', '-lgcc')
            targets[name] = {'sha256': ai_build.digest(binary), 'imports': ai_build.verify(objdump, binary, {})}
    finally:
        (out/'build.json').write_text(json.dumps({'commands': commands, 'targets': targets,
                                                 'compiler_sha256': ai_build.digest(cc)}, indent=2) + '\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('toolchain', 'inventory', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    build(a.toolchain.resolve(), a.inventory.resolve(), a.output.resolve())
