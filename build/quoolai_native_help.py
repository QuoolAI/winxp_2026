#!/usr/bin/env python3
"""Generate native control/candidate media for the Display Settings WM_HELP path.

The build driver only writes to C:\\nt on a disposable build-VM overlay.
Installed SP3 ThemeUI must pass a separate provenance and compatibility review
before this experimental output can be staged in a desktop image.
"""
import argparse
import json
import subprocess
from pathlib import Path

from ai_build import digest
from prepare_cve import crlf

ROOT = Path(__file__).resolve().parents[1]
FILE = 'shell/themes/themeui/settingspg.cpp'
SOURCE_SHA = '85d2c2fad1b7b973e00aa1e1d5a0762ce8212083d3a3de400ea3340e2def527c'
PATTERN = b'''    case WM_HELP:
        WinHelp((HWND)((LPHELPINFO)lParam)->hItemHandle, TEXT("display.hlp"), HELP_WM_HELP,
            (DWORD_PTR)(LPTSTR)sc_MultiMonitorHelpIds);
        break;
'''
REPLACEMENT = b'''    case WM_HELP:
    {
        LPHELPINFO helpInfo = (LPHELPINFO)lParam;
        if (helpInfo && helpInfo->cbSize == sizeof(HELPINFO) &&
            helpInfo->iContextType == HELPINFO_WINDOW &&
            (helpInfo->iCtrlId == IDC_SCREENSIZE || helpInfo->iCtrlId == IDC_COLORBOX) &&
            QuoolAI_RequestHelp(GetAncestor(_hDlg, GA_ROOT), (HWND)helpInfo->hItemHandle))
            break;
        WinHelp((HWND)((LPHELPINFO)lParam)->hItemHandle, TEXT("display.hlp"), HELP_WM_HELP,
            (DWORD_PTR)(LPTSTR)sc_MultiMonitorHelpIds);
        break;
    }
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--control', action='store_true')
    args = parser.parse_args()
    source = args.reference.resolve() / FILE
    out = args.output.resolve()
    if not out.is_relative_to(ROOT / '.work') or digest(source) != SOURCE_SHA:
        parser.error('private .work output and the reviewed reference file are required')
    before = source.read_bytes()
    newline = b'\r\n' if b'\r\n' in before else b'\n'
    pattern = PATTERN.replace(b'\n', newline)
    if before.count(pattern) != 1:
        raise ValueError('expected exactly one Display Settings help handler')
    api = (ROOT / 'components/quoolai/integration.h').read_bytes().replace(b'\n', newline)
    # Embed the tiny SDK in one source file so the native builder can verify the
    # original file and replace it without changing the source directory layout.
    anchor = b'#include <devguid.h>' + newline
    if before.count(anchor) != 1:
        raise ValueError('expected exactly one native include anchor')
    after = before.replace(pattern, REPLACEMENT.replace(b'\n', newline))
    after = after.replace(anchor, anchor + newline + api + newline)
    media = out / 'media'
    original = media / 'original' / FILE
    original.parent.mkdir(parents=True, exist_ok=False)
    original.write_bytes(before)
    record = {'status': 'control' if args.control else 'experimental', 'file': FILE,
              'reference_sha256': SOURCE_SHA}
    if not args.control:
        candidate = media / 'patched' / FILE
        candidate.parent.mkdir(parents=True)
        candidate.write_bytes(after)
        record['candidate_sha256'] = digest(candidate)
    win_path = FILE.replace('/', '\\')
    (media / 'originals.txt').write_bytes(crlf([win_path]))
    (media / 'files.txt').write_bytes(crlf([] if args.control else [win_path]))
    (media / 'dirs.txt').write_bytes(crlf([
        r'shell\published\inc', r'shell\lib\shguid', r'shell\lib\ieguid',
        r'shell\themes\themeldr', r'shell\themes\themeui']))
    (media / 'outputs.txt').write_bytes(crlf([r'shell\themes\themeui\obj\i386\themeui.dll']))
    driver = (ROOT / 'build/native-cve-build.cmd').read_bytes().replace(b'\r\n', b'\n')
    anchor = b'set "XP25_CVE_STEP=0"'
    directories = (
        br'if not exist C:\nt\shell\lib\obj\i386 mkdir C:\nt\shell\lib\obj\i386' + b'\n' +
        br'if not exist C:\nt\shell\inc\obj\i386 mkdir C:\nt\shell\inc\obj\i386')
    if driver.count(anchor) != 1:
        raise ValueError('unexpected native driver')
    driver = driver.replace(anchor, directories + b'\n' + anchor)
    (media / 'build.cmd').write_bytes(driver.replace(b'\n', b'\r\n'))
    iso = out / 'native-help.iso'
    command = ['xorriso', '-as', 'mkisofs', '-quiet', '-J', '-R', '-o', str(iso), str(media)]
    subprocess.run(command, check=True)
    record.update({'command': command, 'iso_sha256': digest(iso)})
    (out / 'manifest.json').write_text(json.dumps(record, indent=2) + '\n')
    print(iso)


if __name__ == '__main__':
    main()
