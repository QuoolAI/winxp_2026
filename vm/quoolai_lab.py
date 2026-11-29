#!/usr/bin/env python3
"""Exercise the QuoolAI candidate in a fresh, NIC-free XP25 guest."""
import argparse
import json
import os
import re
import subprocess
import time
from pathlib import Path

from PIL import Image

import aero_visual as av
import pinball_lab as pinball

ROOT = Path(__file__).resolve().parents[1]


class QuoolLab:
    def __init__(self, run, qmp, scale):
        self.run = run
        self.qmp = qmp
        self.ui = av.Session(run, qmp, scale)
        self.width = self.height = 0
        self.checks = {}

    def serial(self):
        return av.serial(self.run)

    def expect(self, pattern, since=0, timeout=20):
        deadline = time.monotonic() + timeout * self.ui.scale
        while time.monotonic() < deadline:
            match = re.search(pattern, self.serial()[since:])
            if match:
                return match
            self.ui.wait(0.25)
        raise RuntimeError(f'missing {pattern!r}. Recent serial output: {self.serial()[-1600:]}')

    def coords(self, mark, since=0):
        match = self.expect(mark + r' x=(\d+) y=(\d+)', since)
        return int(match[1]), int(match[2])

    def shot(self, name):
        self.ui.shot(name)
        with Image.open(self.run / (name + '.png')) as image:
            self.width, self.height = image.size

    def move(self, x, y):
        coords = {'x': round(x * 32767 / (self.width - 1)), 'y': round(y * 32767 / (self.height - 1))}
        self.qmp.call('input-send-event', {'events': [
            {'type': 'abs', 'data': {'axis': axis, 'value': value}} for axis, value in coords.items()]})

    def click(self, x, y):
        self.move(x, y)
        for down in (True, False):
            self.qmp.call('input-send-event', {'events': [
                {'type': 'btn', 'data': {'down': down, 'button': 'left'}}]})

    def command(self, command, marker=None):
        if not marker:
            self.ui.run_cmd(command, 2)
            return
        recent = len(self.serial())
        for _ in range(3):
            self.ui.key('esc', pause=0.35 * self.ui.scale)
            self.ui.run_cmd(command, 2)
            try:
                self.expect(marker, recent, timeout=9)
                return
            except RuntimeError as error:
                if not str(error).startswith('missing '):
                    raise
        self.expect(marker, recent, timeout=1)

    def open_help(self):
        mark = len(self.serial())
        for _ in range(3):
            self.ui.key('esc')
            self.ui.key('ctrl-esc', pause=2 * self.ui.scale)
            self.ui.key('h')
            try:
                self.expect('QUOOL_ARTICLE title=Windows interface help', mark, timeout=12)
                return
            except RuntimeError as error:
                if not str(error).startswith('missing '):
                    raise
        self.expect('QUOOL_ARTICLE title=Windows interface help', mark, timeout=1)

    def close_article(self):
        mark = len(self.serial())
        latest = self.serial().rsplit('QUOOL_ARTICLE title=', 1)[-1]
        found = re.search(r'QUOOL_CLOSE x=(\d+) y=(\d+)', latest)
        if found:
            self.click(int(found[1]), int(found[2]))
            try:
                self.expect('QUOOL_ARTICLE_HIDDEN', mark, timeout=4)
                return
            except RuntimeError as error:
                if not str(error).startswith('missing '):
                    raise
        for key in ('esc', 'esc', 'alt-f4'):
            self.ui.key(key)
            try:
                self.expect('QUOOL_ARTICLE_HIDDEN', mark, timeout=4)
                return
            except RuntimeError as error:
                if not str(error).startswith('missing '):
                    raise
        self.expect('QUOOL_ARTICLE_HIDDEN', mark, timeout=1)

    def target_outline(self, coord, since):
        deadline = time.monotonic() + 15 * self.ui.scale
        while time.monotonic() < deadline:
            for match in re.finditer(r'QUOOL_HIGHLIGHT x=(-?\d+) y=(-?\d+) width=(\d+) height=(\d+)', self.serial()[since:]):
                x, y, w, h = map(int, match.groups())
                if x <= coord[0] < x + w and y <= coord[1] < y + h:
                    return
            self.ui.wait(0.25)
        raise RuntimeError(f'target outline never reached {coord}')

    def pick(self, coord, pattern):
        mark = len(self.serial())
        self.ui.key('ctrl-alt-f1')
        self.move(*coord)
        self.target_outline(coord, mark)
        self.click(*coord)
        return self.expect(pattern, mark)

    def scenario(self):
        self.ui.key('esc', 'esc')
        for args, mark in [('--watch', 'WATCH_READY'), ('--mock-config', 'MOCK_CONFIGURED'), ('--mock', 'MOCK_READY')]:
            self.command(r'D:\quool_probe.exe ' + args, 'QUOOL_' + mark)
        self.open_help()
        self.shot('01-start-menu-help')
        self.checks['explorer_start_menu_help'] = True
        self.close_article()
        mark = len(self.serial())
        self.command('control desk.cpl,,4', 'QUOOL_DISPLAY id=1808')
        slider = self.coords(r'QUOOL_DISPLAY id=1808 class=msctls_trackbar32', mark)
        self.shot('02-display-settings')
        start = time.monotonic()
        resolution_start = len(self.serial())
        self.pick(slider, r'QUOOL_ARTICLE title=Screen resolution \| source=Built-in reference')
        self.checks['screen_resolution_offline'] = True
        self.checks['selection_observed_ms'] = round((time.monotonic() - start) * 1000)
        self.shot('03-screen-resolution')
        mark = len(self.serial())
        self.click(*self.coords('QUOOL_ASK', resolution_start))
        self.expect(r'QUOOL_ARTICLE title=Screen resolution \| source=AI explanation', mark)
        self.expect(r'QUOOL_MOCK_COUNT=1\b', mark)
        self.shot('04-ai-article')
        self.click(*self.coords('QUOOL_ASK', mark))
        self.expect(r'QUOOL_ARTICLE title=Screen resolution \| source=Cached AI explanation', mark)
        self.ui.wait(2)
        if re.search(r'QUOOL_MOCK_COUNT=(?:[2-9]|\d{2,})\b', self.serial()[mark:]):
            raise RuntimeError('cached article made an extra network request')
        self.checks['chat_completions_and_cache'] = True
        self.close_article()
        self.ui.key('alt-f4')
        mark = len(self.serial())
        self.command(r'D:\quool_probe.exe', 'QUOOL_FIXTURE_READY')
        button = self.coords('QUOOL_FIXTURE_BUTTON', mark)
        help_button = self.coords('QUOOL_FIXTURE_HELP', mark)
        self.shot('05-existing-caption-button')
        mark = len(self.serial())
        self.click(*help_button)
        self.expect('QUOOL_FIXTURE_CAPTION', mark)
        self.move(*button)
        self.expect(r'QUOOL_HIGHLIGHT x=', mark)
        self.click(*button)
        self.expect('QUOOL_ARTICLE title=Button', mark)
        if 'QUOOL_FIXTURE_ACTIVATED' in self.serial()[mark:]:
            raise RuntimeError('a QuoolAI selection activated the underlying control')
        self.checks['native_caption_existing_button_and_click_suppression'] = True
        self.close_article()
        mark = len(self.serial())
        self.click(*button)
        self.expect('QUOOL_FIXTURE_ACTIVATED', mark)
        mark = len(self.serial())
        self.ui.key('f1')
        self.expect('QUOOL_FIXTURE_F1', mark)
        self.expect('QUOOL_ARTICLE title=(Button|Window)', mark)
        self.checks['native_wm_help_f1'] = True
        self.close_article()
        for cycle in range(3):
            mark = len(self.serial())
            self.ui.key('ctrl-alt-f1')
            self.move(*button)
            self.expect(r'QUOOL_HIGHLIGHT x=', mark)
            self.ui.key('esc')
            self.expect('QUOOL_HIGHLIGHT_HIDDEN', mark)
            if 'QUOOL_ARTICLE title=' in self.serial()[mark:]:
                raise RuntimeError('cancelled selection produced an article')
        self.click(*button)
        self.expect('QUOOL_FIXTURE_ACTIVATED', mark)
        self.checks['escape_and_normal_click_after_cancellation'] = True
        self.ui.key('alt-f4')
        mark = len(self.serial())
        self.command('notepad.exe', 'QUOOL_NOTEPAD_EDIT')
        self.shot('06-notepad')
        notepad = self.coords('QUOOL_NOTEPAD_EDIT', mark)
        self.pick(notepad, 'QUOOL_ARTICLE title=Text field')
        self.checks['notepad_selection'] = True
        self.close_article()
        self.ui.key('alt-f4')
        mark = len(self.serial())
        self.command(r'D:\quool_probe.exe --credential', 'QUOOL_FIXTURE_READY')
        button = self.coords('QUOOL_FIXTURE_BUTTON', mark)
        mark = len(self.serial())
        self.ui.key('ctrl-alt-f1')
        self.move(*button)
        self.ui.wait(1)
        self.click(*button)
        self.expect('QUOOL_FIXTURE_ACTIVATED', mark)
        if 'QUOOL_HIGHLIGHT x=' in self.serial()[mark:] or 'QUOOL_ARTICLE title=' in self.serial()[mark:]:
            raise RuntimeError('selection armed on a window with a password edit')
        self.checks['standard_credential_window_excluded'] = True
        self.ui.key('alt-f4')
        if self.ui.probe('classic', 'XP25_AERO_CLASSIC') != '0x00000000':
            raise RuntimeError('cannot switch to Windows Classic')
        self.open_help()
        self.shot('07-classic-help')
        self.close_article()
        args = f'apply {av.STYLE} Aero NormalSize'
        if self.ui.probe(args, 'XP25_AERO_APPLY') != '0x00000000':
            raise RuntimeError('cannot switch to XP25 Aero')
        self.open_help()
        self.shot('08-aero-help')
        self.close_article()
        self.checks['classic_and_aero_popup'] = True
        return self.checks


    def protection(self):
        self.ui.key('esc', 'esc')
        self.command(r'D:\quool_probe.exe --watch', 'QUOOL_WATCH_READY')
        self.command(r'D:\quool_probe.exe --off-desktop', 'QUOOL_OFF_DESKTOP_REJECTED')
        self.checks['alternate_desktop_launch_declined'] = True
        self.command(r'C:\WINDOWS\QuoolAI.exe', 'QUOOL_ARTICLE title=Windows interface help')
        self.shot('00-help')
        self.close_article()
        if self.ui.probe('watch-display', 'XP25_AERO_WATCH') != 'started':
            raise RuntimeError('cannot start display observation')
        self.command(r'"C:\Program Files\Windows NT\Pinball\pinball.exe"')
        desktop = pinball.observe(self.ui, lambda row: pinball.windowed(row, 32))
        fullscreen_before = len(pinball.displays(self.serial()))
        self.ui.key('f4')
        pinball.observe(self.ui, pinball.fullscreen, fullscreen_before)
        self.shot('01-pinball-fullscreen')
        mark = len(self.serial())
        self.ui.key('ctrl-alt-f1')
        self.move(self.width // 2, self.height // 2)
        self.ui.wait(2)
        if 'QUOOL_HIGHLIGHT x=' in self.serial()[mark:] or 'QUOOL_ARTICLE title=' in self.serial()[mark:]:
            raise RuntimeError('QuoolAI armed selection in a full-screen game')
        pinball.observe(self.ui, pinball.fullscreen, fullscreen_before)
        self.shot('02-pinball-after-hotkey')
        self.checks['pinball_fullscreen_excluded'] = True
        windowed_before = len(pinball.displays(self.serial()))
        self.ui.key('f4')
        pinball.observe(self.ui, lambda row: pinball.windowed(row, desktop['bpp']), windowed_before)
        self.checks['pinball_returned_to_desktop_mode'] = True
        self.ui.key('alt-f4')
        return self.checks


def run_lab(image, iso, output, cpus, accel, protection_only):
    if not output.is_relative_to(ROOT / '.work') or not image.is_relative_to(ROOT / '.work'):
        raise ValueError('this lab requires a private .work candidate and run path')
    manifest = json.loads((image.parent / 'image.json').read_text())
    if image.stat().st_mode & 0o222 or av.sha(image) != manifest['disk_sha256']:
        raise ValueError('the staged candidate hash changed')
    if cpus == 2 and '/WINDOWS/system32/xp25hal.dll' not in manifest['guest_files']:
        raise ValueError('two-vCPU test requires the staged MP HAL and kernel')
    output.mkdir(parents=True, exist_ok=False)
    previous = Path.cwd()
    os.chdir(output)
    try:
        av.lab.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', image, 'disk.qcow2'])
        command = ['qemu-system-i386', '-name', output.name, '-machine', 'pc-i440fx-8.2',
                   '-accel', accel if accel == 'kvm' else 'tcg,thread=single',
                   '-cpu', 'qemu32', '-m', '1024', '-smp', str(cpus), '-nodefaults', '-nic', 'none',
                   '-vga', 'std', '-usb', '-device', 'usb-tablet', '-display', 'none', '-monitor', 'none',
                   '-qmp', 'unix:qmp.sock,server=on,wait=off', '-serial', 'file:serial.log',
                   '-drive', 'file=disk.qcow2,format=qcow2,if=ide,index=0',
                   '-drive', f'file={iso},format=raw,readonly=on,if=ide,index=2,media=cdrom',
                   '-rtc', 'base=localtime', '-boot', 'order=c', '-pidfile', 'qemu.pid',
                   '-no-reboot', '-no-shutdown', '-daemonize']
        inputs = {'command': command, 'image': str(image), 'image_sha256': manifest['disk_sha256'],
                  'iso_sha256': av.sha(iso), 'harness_sha256': av.sha(Path(__file__)),
                  'protection_only': protection_only}
        (output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
        subprocess.run(command, check=True)
        scale = 2 if accel == 'tcg' else 1
        with av.lab.QMP() as qmp:
            av.logon(output, qmp, scale)
            lab = QuoolLab(output, qmp, scale)
            try:
                if protection_only:
                    lab.protection()
                else:
                    lab.scenario()
                pinball.power_off(lab.ui)
                lab.checks['guest_shutdown'] = True
                qmp.call('quit')
            finally:
                (output / 'checks.json').write_text(json.dumps(lab.checks, indent=2) + '\n')
        (output / 'image-check.log').write_bytes(av.lab.run(['qemu-img', 'check', 'disk.qcow2']))
        (output / 'disk.qcow2').chmod(0o444)
    except Exception as error:
        av.retain_failure(output, error)
        raise
    finally:
        os.chdir(previous)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('image', 'iso', 'output'):
        p.add_argument('--' + arg, required=True, type=Path)
    p.add_argument('--cpus', type=int, choices=(1, 2), default=1)
    p.add_argument('--accel', choices=('kvm', 'tcg'), default='kvm')
    p.add_argument('--protection-only', action='store_true')
    args = p.parse_args()
    run_lab(args.image.resolve(), args.iso.resolve(), args.output.resolve(), args.cpus, args.accel,
            args.protection_only)
