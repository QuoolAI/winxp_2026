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
        if self.width<=1 or self.height<=1:
            self.shot('pointer-desktop')
        coords = {'x': round(x * 32767 / (self.width - 1)), 'y': round(y * 32767 / (self.height - 1))}
        self.qmp.call('input-send-event', {'events': [
            {'type': 'abs', 'data': {'axis': axis, 'value': value}} for axis, value in coords.items()]})

    def click(self, x, y):
        self.move(x, y)
        time.sleep(0.12)
        for down in (True, False):
            self.qmp.call('input-send-event', {'events': [
                {'type': 'btn', 'data': {'down': down, 'button': 'left'}}]})
            time.sleep(0.15 * self.ui.scale)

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
        marker = 'QUOOL_ARTICLE title=Windows interface help'
        for _ in range(3):
            self.ui.key('esc')
            self.ui.key('ctrl-esc', pause=2 * self.ui.scale)
            self.ui.key('h')
            if 'QUOOL_TEST_START_MENU' in self.serial():
                recent = len(self.serial())
                try:
                    shown = self.expect(marker+'|QUOOL_START_MENU_VISIBLE', recent, timeout=4)
                    if shown[0] == 'QUOOL_START_MENU_VISIBLE' and marker not in self.serial()[mark:]:
                        self.ui.key('ret')
                except RuntimeError as error:
                    if not str(error).startswith('missing '):
                        raise
            try:
                self.expect(marker, mark, timeout=18)
                return
            except RuntimeError as error:
                if not str(error).startswith('missing '):
                    raise
        self.expect(marker, mark, timeout=1)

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
        if 'QUOOL_TEST_LAUNCH_KEYS' in self.serial():
            self.prepare_test_child('ctrl-alt-f10', r'QUOOL_ARTICLE_HIDDEN|QUOOL_TEST_POPUP_CLOSED')
            return
        for key in ('esc', 'esc', 'alt-f4'):
            self.ui.key(key)
            try:
                self.expect('QUOOL_ARTICLE_HIDDEN', mark, timeout=4)
                return
            except RuntimeError as error:
                if not str(error).startswith('missing '):
                    raise
        self.expect('QUOOL_ARTICLE_HIDDEN', mark, timeout=1)

    def target_outline(self, coord, since, max_height=None, timeout=15):
        deadline = time.monotonic() + timeout * self.ui.scale
        while time.monotonic() < deadline:
            for match in re.finditer(r'QUOOL_HIGHLIGHT x=(-?\d+) y=(-?\d+) width=(\d+) height=(\d+)', self.serial()[since:]):
                x, y, w, h = map(int, match.groups())
                if x <= coord[0] < x + w and y <= coord[1] < y + h and (max_height is None or h<=max_height):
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
        for marker in ('WATCH_READY','MOCK_CONFIGURED','MOCK_READY'):
            self.expect('QUOOL_'+marker, timeout=25)
        self.open_help()
        self.shot('01-start-menu-help')
        self.checks['explorer_start_menu_help'] = True
        self.close_article()
        mark = len(self.serial())
        self.launch_test_app('ctrl-alt-f2','control desk.cpl,,4','QUOOL_DISPLAY id=1808')
        slider = self.coords(r'QUOOL_DISPLAY id=1808 class=msctls_trackbar32', mark)
        self.shot('02-display-settings')
        start = time.monotonic()
        resolution_start = len(self.serial())
        self.click(*self.coords(r'QUOOL_CAPTION #32770', resolution_start))
        self.expect('QUOOL_SELECTION_ARMED',resolution_start)
        slider=self.coords(r'QUOOL_DISPLAY id=1808 class=msctls_trackbar32',len(self.serial()))
        self.move(*slider)
        self.target_outline(slider,resolution_start,max_height=55)
        self.click(*slider)
        self.expect(r'QUOOL_ARTICLE title=Screen resolution \| source=Built-in reference', resolution_start)
        self.checks['stock_display_caption'] = True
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
        if 'QUOOL_TEST_ACTIVE_TARGETS' not in self.serial():
            self.ui.key('alt-f4')
        mark = len(self.serial())
        if 'QUOOL_TEST_ACTIVE_TARGETS' in self.serial():
            self.launch_test_app('ctrl-alt-f3',r'D:\quool_probe.exe','QUOOL_BUTTON_ACTIVE')
            button=self.coords('QUOOL_BUTTON_ACTIVE',mark)
            help_button=self.coords('QUOOL_CAPTION XP25.QuoolAI.TestFixture',mark)
        else:
            self.launch_test_app('ctrl-alt-f3',r'D:\quool_probe.exe','QUOOL_FIXTURE_READY')
            button = self.coords('QUOOL_FIXTURE_BUTTON', mark)
            help_button = self.coords('QUOOL_FIXTURE_HELP', mark)
        self.shot('05-existing-caption-button')
        mark = len(self.serial())
        self.click(*help_button)
        # The companion handles the native Help slot before the application's handler.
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
        if 'QUOOL_TEST_ACTIVE_TARGETS' not in self.serial():
            self.ui.key('alt-f4')
        mark = len(self.serial())
        self.launch_test_app('ctrl-alt-f8','notepad.exe','QUOOL_NOTEPAD_EDIT')
        self.shot('06-notepad')
        notepad = self.coords('QUOOL_NOTEPAD_EDIT', mark)
        caption = self.coords('QUOOL_CAPTION Notepad', mark)
        self.click(*caption)
        self.move(*notepad)
        self.target_outline(notepad, mark)
        mark = len(self.serial())
        self.click(*caption)
        self.expect('QUOOL_SELECTION_ENDED', mark)
        mark = len(self.serial())
        self.click(*self.coords('QUOOL_CAPTION Notepad', mark))
        self.expect('QUOOL_SELECTION_ARMED', mark)
        self.move(*notepad)
        self.target_outline(notepad, mark)
        self.click(*notepad)
        self.expect('QUOOL_ARTICLE title=Text field', mark)
        self.checks['ordinary_caption_and_second_click_cancel'] = True
        self.checks['notepad_selection'] = True
        self.close_article()
        self.click(*notepad)
        mark = len(self.serial())
        self.ui.key('f1')
        self.expect('QUOOL_ARTICLE title=Text field', mark)
        self.checks['stock_notepad_f1'] = True
        self.close_article()
        if 'QUOOL_TEST_ACTIVE_TARGETS' not in self.serial():
            self.ui.key('alt-f4')
        mark = len(self.serial())
        self.launch_test_app('ctrl-alt-f4',r'C:\xp25\quool_lab_probe.exe --registered','QUOOL_REGISTERED_CONTROL_SENT')
        self.expect(r'QUOOL_ARTICLE title=Fixture validation \| source=Application-provided documentation',mark)
        self.checks['developer_control_article']=True
        self.close_article()
        if 'QUOOL_TEST_ACTIVE_TARGETS' not in self.serial():
            self.ui.key('alt-f4')
        mark=len(self.serial())
        if 'QUOOL_TEST_ACTIVE_TARGETS' in self.serial():
            self.launch_test_app('ctrl-alt-f5',r'D:\quool_probe.exe --credential','QUOOL_CREDENTIAL_ACTIVE')
            button=self.coords('QUOOL_CREDENTIAL_ACTIVE',mark)
        else:
            self.launch_test_app('ctrl-alt-f5',r'D:\quool_probe.exe --credential','QUOOL_FIXTURE_READY')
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
        if 'QUOOL_TEST_THEME_KEYS' in self.serial():
            theme_start=len(self.serial())
            self.ui.key('ctrl-shift-f8')
            self.expect('XP25_AERO_CLASSIC=0x00000000|QUOOL_THEME_CLASSIC',theme_start,timeout=120)
        elif self.ui.probe('classic', 'XP25_AERO_CLASSIC') != '0x00000000':
            raise RuntimeError('cannot switch to Windows Classic')
        self.open_help()
        self.shot('07-classic-help')
        self.close_article()
        args = f'apply {av.STYLE} Aero NormalSize'
        if 'QUOOL_TEST_THEME_KEYS' in self.serial():
            theme_start=len(self.serial())
            self.ui.key('ctrl-shift-f9')
            self.expect('XP25_AERO_APPLY=0x00000000|QUOOL_THEME_AERO',theme_start,timeout=120)
        elif self.ui.probe(args, 'XP25_AERO_APPLY') != '0x00000000':
            raise RuntimeError('cannot switch to XP25 Aero')
        self.open_help()
        self.shot('08-aero-help')
        self.close_article()
        self.checks['classic_and_aero_popup'] = True
        return self.checks


    def frame_cases(self):
        self.expect('QUOOL_WATCH_READY')
        offset=0
        for name,apply in [('luna','APPLY'),('classic','CLASSIC'),('aero','APPLY')]:
            theme=self.expect('XP25_AERO_'+apply+'=0x00000000',offset,timeout=100)
            start=offset+theme.end()
            match=self.expect(r'QUOOL_FRAME_MATRIX=(PASS|FAIL)',start,timeout=160)
            offset=start+match.end()
            self.checks[name]={'pass':match[1]=='PASS','observations':[
                line for line in self.serial()[start:offset].splitlines() if line.startswith('QUOOL_FRAME_')]}
        if not all(self.checks[name]['pass'] for name in ('luna','classic','aero')):
            raise RuntimeError('frame cases failed; see per-theme observations')

    def live(self):
        self.expect('QUOOL_WATCH_READY')
        self.expect('QUOOL_MOCK_CONFIGURED')
        display = 'QUOOL_DISPLAY id=1808 class=msctls_trackbar32'
        self.expect(display, timeout=60)
        slider = self.coords(display, len(self.serial()))
        self.pick(slider, r'QUOOL_ARTICLE title=Screen resolution \| source=Built-in reference')
        mark = len(self.serial())
        self.click(*self.coords('QUOOL_ASK', self.serial().rfind('QUOOL_ARTICLE title=Screen resolution')))
        self.expect(r'QUOOL_ARTICLE title=Screen resolution \| source=AI explanation', mark, timeout=50)
        self.shot('live-model-article')
        self.checks['live_https_article'] = True

    def prepare_test_child(self, key, marker):
        mark=len(self.serial())
        for attempt in range(3):
            self.ui.key(key)
            try:
                return self.expect(marker,mark,timeout=12)
            except RuntimeError:
                if attempt==2: raise

    def launch_test_app(self,key,command,marker):
        if 'QUOOL_TEST_LAUNCH_KEYS' in self.serial():
            try:
                self.prepare_test_child(key,marker)
                return
            except RuntimeError as error:
                if not str(error).startswith('missing '):
                    raise
        self.command(command,marker)

    def lock_session(self):
        from winlogon_screensaver_probe import dialog_present
        self.expect('QUOOL_WATCH_READY')
        self.shot('default-desktop')
        self.prepare_test_child('ctrl-alt-f8','QUOOL_NOTEPAD_EDIT')
        mark=len(self.serial())
        self.ui.key('ctrl-alt-f1')
        self.expect('QUOOL_SELECTION_ARMED',mark)
        self.ui.key('meta_l-l')
        # This build can enter MSGINA unlocking without emitting the SENS notification.
        self.expect(r'gina_dialog_edit_1954_enabled_1_visible_1","status":0,"phase":"unlocking"',mark,timeout=60)
        self.expect(r'QUOOL_SELECTION_ENDED|QUOOL_LOCK_IDLE_NO_ARTICLE',mark+self.serial()[mark:].index('QUOOL_SELECTION_ARMED'))
        self.shot('locked-before-help')
        if not dialog_present(self.run/'locked-before-help.ppm'):
            raise RuntimeError('locked station dialog was not visible')
        mark=len(self.serial())
        self.ui.key('ctrl-alt-f1')
        self.ui.wait(2)
        self.expect('QUOOL_LOCK_IDLE_NO_ARTICLE',mark,timeout=20)
        self.shot('locked-after-help')
        trace=self.serial()[mark:]
        if ('QUOOL_SELECTION_ARMED' in trace or 'QUOOL_ARTICLE title=' in trace or
                not dialog_present(self.run/'locked-after-help.ppm')):
            raise RuntimeError('unexpected change on the locked desktop')
        self.checks['armed_selection_cancelled_on_real_lock']=True
        self.checks['locked_desktop_help_declined']=True
        self.ui.key('ctrl-a','backspace','ret')
        self.prepare_test_child('ctrl-alt-f8','QUOOL_NOTEPAD_EDIT')
        mark=len(self.serial())
        self.ui.key('f1')
        self.expect(r'QUOOL_ARTICLE title=Text field \| source=',mark)
        self.shot('unlocked-help')
        self.close_article()
        self.checks['regular_help_after_unlock']=True

    def controls(self):
        self.expect('QUOOL_WATCH_READY')
        self.shot('default-desktop')
        self.open_help()
        self.prepare_test_child('ctrl-alt-f10',r'QUOOL_ARTICLE_HIDDEN|QUOOL_TEST_POPUP_CLOSED')
        self.prepare_test_child('ctrl-alt-f8','QUOOL_NOTEPAD_EDIT')
        mark=len(self.serial())
        self.ui.key('ctrl-o')
        self.expect('QUOOL_OPEN_FILENAME',mark)
        for label,topic in (('QUOOL_OPEN_FILENAME','File name'),('QUOOL_OPEN_FILETYPE','Files of type')):
            mark=len(self.serial())
            point=self.coords(label,mark)
            self.pick(point,'QUOOL_ARTICLE title='+topic+r' \| source=Built-in reference')
            self.shot('common-'+label.lower())
            self.prepare_test_child('ctrl-alt-f10',r'QUOOL_ARTICLE_HIDDEN|QUOOL_TEST_POPUP_CLOSED')
        self.checks['common_open_file_name_and_type']=True
        self.ui.key('esc')
        self.prepare_test_child('ctrl-alt-f8','QUOOL_NOTEPAD_EDIT')
        mark=len(self.serial())
        # Pressing Alt as part of the help shortcut dismisses an already open
        # native menu. Enter selection first, then use the menu's access key.
        self.ui.key('ctrl-alt-f1')
        self.expect('QUOOL_SELECTION_ARMED',mark)
        self.ui.key('alt-f')
        point=self.coords('QUOOL_NOTEPAD_OPEN_COMMAND',mark)
        self.move(*point)
        self.target_outline(point,mark,max_height=40)
        self.click(*point)
        self.expect(r'QUOOL_ARTICLE title=Open in Notepad \| source=Built-in reference',mark)
        if 'QUOOL_OPEN_FILENAME' in self.serial()[mark:]:
            raise RuntimeError('inspecting the Open command launched the common dialog')
        self.shot('notepad-open-command')
        self.checks['notepad_menu_command_without_activation']=True
        self.prepare_test_child('ctrl-alt-f10',r'QUOOL_ARTICLE_HIDDEN|QUOOL_TEST_POPUP_CLOSED')
        self.ui.key('esc','alt-f4')
        mark=len(self.serial())
        self.prepare_test_child('ctrl-alt-f9','QUOOL_LIST_SECOND')
        point=self.coords('QUOOL_LIST_SECOND',mark)
        mark=len(self.serial())
        self.pick(point,r'QUOOL_ARTICLE title=List item \| source=')
        if 'QUOOL_LIST_ACTIVATED' in self.serial()[mark:]:
            raise RuntimeError('inspection changed the list selection')
        self.shot('msaa-list-item')
        self.checks['list_item_without_activation']=True
        self.prepare_test_child('ctrl-alt-f10',r'QUOOL_ARTICLE_HIDDEN|QUOOL_TEST_POPUP_CLOSED')

    def system_controls(self):
        self.expect('QUOOL_WATCH_READY')
        self.expect('QUOOL_SYSDM_PERFORMANCE', timeout=60)
        for key, title in (('PERFORMANCE', 'Performance Options'),
                           ('PROFILES', 'User Profiles'), ('RECOVERY', 'Startup and Recovery')):
            marker = 'QUOOL_SYSDM_' + key
            point = self.coords(marker, len(self.serial()))
            self.pick(point, 'QUOOL_ARTICLE title=' + title + r' \| source=Built-in reference')
            self.shot('system-' + key.lower())
            self.close_article()
            # The original page must remain active. A Settings click would open its dialog.
            self.expect(marker, len(self.serial()))
        self.checks['system_advanced_settings_distinguished_without_opening_dialogs'] = True

    def browser_case(self):
        self.expect('QUOOL_WATCH_READY')
        self.shot('initial-desktop')
        mark=len(self.serial())
        self.ui.key('ctrl-alt-f11')
        match=self.expect(r'QUOOL_BROWSER_TARGET x=(\d+) y=(\d+)',mark,timeout=120)
        point=int(match[1]),int(match[2])
        # Wait for another responsive sample at the same point after startup.
        self.expect('QUOOL_BROWSER_TARGET',len(self.serial()),timeout=80)
        self.shot('supermium-frame')
        self.checks['supermium_caption_observed']='QUOOL_CAPTION Supermium' in self.serial()[mark:]
        mark=len(self.serial())
        self.ui.key('ctrl-alt-f1')
        self.expect('QUOOL_SELECTION_ARMED',mark)
        self.move(*point)
        self.target_outline(point,mark,timeout=45)
        self.click(*point)
        result=self.expect(r'QUOOL_ARTICLE title=([^|\r\n]+) \| source=',mark)
        if result[1].strip() != 'Supermium browser window':
            raise RuntimeError('the observed browser region did not resolve to its installed XP25 article')
        self.checks['supermium_keyboard_article']=result[1].strip()
        self.shot('supermium-context')
        self.prepare_test_child('ctrl-alt-f10',r'QUOOL_ARTICLE_HIDDEN|QUOOL_TEST_POPUP_CLOSED')

    def protection(self):
        self.ui.key('esc', 'esc')
        self.expect('QUOOL_WATCH_READY')
        self.command(r'D:\quool_probe.exe --off-desktop', 'QUOOL_OFF_DESKTOP_REJECTED')
        self.checks['alternate_desktop_launch_declined'] = True
        self.command(r'C:\WINDOWS\QuoolAI.exe', 'QUOOL_ARTICLE title=Windows interface help')
        self.shot('00-help')
        self.close_article()
        self.expect('XP25_AERO_WATCH=started')
        self.command(r'"C:\Program Files\Windows NT\Pinball\pinball.exe"')
        desktop = pinball.observe(self.ui, lambda row: pinball.windowed(row, 32))
        fullscreen_before = len(pinball.displays(self.serial()))
        self.click((desktop['left']+desktop['right'])//2, max(35,desktop['top']+60))
        for attempt in range(3):
            self.ui.wait(2)
            self.ui.key('f4')
            try:
                pinball.observe(self.ui,pinball.fullscreen,fullscreen_before,timeout=18)
                break
            except (TimeoutError, RuntimeError):
                if attempt==2: raise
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


def run_lab(image, iso, output, cpus, accel, protection_only, model_port=None, frame_cases=False, lock_only=False, controls=False, benchmark=False, browser=False, system_controls=False):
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
        bootstrap = output/'QuoolAILab.cmd'
        cmd = ['@echo off',r'copy /y D:\quool_probe.exe C:\xp25\quool_lab_probe.exe >nul']
        if not protection_only:
            cmd.append(r'D:\quool_probe.exe '+('--live-config' if model_port else '--mock-config'))
        if model_port:
            cmd.append(r'start "" "%SystemRoot%\QuoolAI.exe" --resident')
        observer='--watch-lock' if lock_only else '--watch-controls' if controls or browser or system_controls else '--watch'
        cmd.append(r'start "" D:\quool_probe.exe '+observer)
        if model_port:
            cmd.append(r'start "" "%SystemRoot%\system32\rundll32.exe" shell32.dll,Control_RunDLL desk.cpl,,4')
        elif system_controls:
            cmd.append(r'start "" "%SystemRoot%\system32\rundll32.exe" shell32.dll,Control_RunDLL sysdm.cpl,,3')
        if not model_port and not protection_only:
            cmd.append(r'start "" D:\quool_probe.exe --mock')
        if frame_cases:
            for change in (f'apply {av.LUNA} NormalColor NormalSize','classic',f'apply {av.STYLE} Aero NormalSize'):
                cmd.extend([r'start "" /wait D:\aero_probe.exe '+change, 'ping -n 3 127.0.0.1 >nul',
                            r'start "" /wait D:\quool_probe.exe --frame-cases'])
        if benchmark:
            cmd.extend([r'start "" C:\WINDOWS\QuoolAI.exe --resident',
                        r'start "" /wait D:\aero_probe.exe apply '+av.LUNA+' NormalColor NormalSize',
                        r'start "" /wait D:\quool_probe.exe --compare-broker'])
        if protection_only:
            cmd.append(r'start "" D:\aero_probe.exe watch-display')
        bootstrap.write_bytes(('\r\n'.join(cmd)+'\r\n').encode('ascii'))
        startup_name = 'QuoolAI.cmd' if model_port else 'QuoolAILab.cmd'
        with av.lab.partition(output/'disk.qcow2',True) as device:
            av.lab.run(['ntfscp','-t',device,bootstrap,
                        '/Documents and Settings/All Users/Start Menu/Programs/Startup/' + startup_name])
        command = ['qemu-system-i386', '-name', output.name, '-machine', 'pc-i440fx-8.2',
                   '-accel', accel if accel == 'kvm' else 'tcg,thread=single',
                   '-cpu', 'qemu32', '-m', '1024', '-smp', str(cpus), '-nodefaults', '-nic', 'none',
                   '-vga', 'std', '-usb', '-device', 'usb-tablet', '-display', 'none', '-monitor', 'none',
                   '-qmp', 'unix:qmp.sock,server=on,wait=off', '-serial', 'file:serial.log',
                   '-drive', 'file=disk.qcow2,format=qcow2,if=ide,index=0',
                   '-drive', f'file={iso},format=raw,readonly=on,if=ide,index=2,media=cdrom',
                   '-rtc', 'base=localtime', '-boot', 'order=c', '-pidfile', 'qemu.pid',
                   '-no-reboot', '-no-shutdown', '-daemonize']
        if model_port:
            if not 1 <= model_port <= 65535: raise ValueError('invalid loopback model port')
            idx = command.index('-nic')
            command[idx:idx+2] = ['-netdev', f'user,id=qa,restrict=on,guestfwd=tcp:10.0.2.100:11434-cmd:/usr/bin/nc 127.0.0.1 {model_port}',
                                  '-device', 'rtl8139,netdev=qa,mac=52:54:00:25:00:02']
        inputs = {'command': command, 'image': str(image), 'image_sha256': manifest['disk_sha256'],
                  'iso_sha256': av.sha(iso), 'harness_sha256': av.sha(Path(__file__)),
                  'protection_only': protection_only, 'lock_only': lock_only, 'controls': controls,
                  'frame_cases': frame_cases,'benchmark':benchmark,'browser':browser,'system_controls':system_controls}
        (output / 'inputs.json').write_text(json.dumps(inputs, indent=2) + '\n')
        subprocess.run(command, check=True)
        scale = 2 if accel == 'tcg' else 1
        with av.lab.QMP() as qmp:
            av.logon(output, qmp, scale)
            lab = QuoolLab(output, qmp, scale)
            try:
                if lock_only:
                    lab.lock_session()
                elif browser:
                    lab.browser_case()
                elif benchmark:
                    lab.expect('QUOOL_BENCH_COMPARE=PASS',timeout=160)
                    rows='\n'.join(row for row in lab.serial().splitlines() if
                                   row.startswith(('QUOOL_BENCH_STATE=','QUOOL_FRAME_BENCH ')))
                    groups=re.findall(r'QUOOL_BENCH_STATE=(on|off)\s+QUOOL_FRAME_BENCH ([^\n]+)',rows)
                    if len(groups)!=3 or [state for state,_ in groups]!=['on','off','on']:
                        raise RuntimeError('missing matched benchmark rows')
                    lab.checks['frame_timings']=[dict(state=state,**{k:int(v) for k,v in re.findall(
                        r'([a-z_]+)=(\d+)',row)}) for state,row in groups]
                elif system_controls:
                    lab.system_controls()
                elif controls:
                    lab.controls()
                elif frame_cases:
                    lab.frame_cases()
                elif model_port:
                    lab.live()
                elif protection_only:
                    lab.protection()
                else:
                    lab.scenario()
                # The guest handles the ACPI power button. Require the same guest-origin
                # shutdown event as the interactive fallback, including on timing runs.
                qmp.call('system_powerdown')
                deadline = time.monotonic() + 35 * scale
                powered_off = False
                while time.monotonic() < deadline:
                    qmp.call('query-status')
                    powered_off = any(av.session.shutdown_event(output, event) for event in qmp.events)
                    qmp.events.clear()
                    if powered_off:
                        break
                    time.sleep(1)
                if not powered_off and system_controls:
                    lab.ui.key('esc', 'esc')
                    lab.ui.run_cmd('shutdown.exe -s -t 0', 2)
                    deadline = time.monotonic() + 90 * scale
                    while time.monotonic() < deadline:
                        qmp.call('query-status')
                        powered_off = any(av.session.shutdown_event(output, event) for event in qmp.events)
                        qmp.events.clear()
                        if powered_off:
                            break
                        time.sleep(1)
                if not powered_off:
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
    p.add_argument('--model-port', type=int, help='forward only the test HTTPS endpoint on host loopback')
    p.add_argument('--frame-cases',action='store_true')
    p.add_argument('--lock-only', action='store_true')
    p.add_argument('--controls', action='store_true')
    p.add_argument('--system-controls', action='store_true')
    p.add_argument('--benchmark', action='store_true')
    p.add_argument('--browser',action='store_true')
    args = p.parse_args()
    run_lab(args.image.resolve(), args.iso.resolve(), args.output.resolve(), args.cpus, args.accel,
            args.protection_only, args.model_port, args.frame_cases, args.lock_only, args.controls,args.benchmark,args.browser,args.system_controls)
