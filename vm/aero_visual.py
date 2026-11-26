#!/usr/bin/env python3
"""XP25 Aero visual regression: one fresh overlay of an engineering image, a scripted session,
a screenshot at each step.

The guest boots with the install CD (D:, the aero probe). XP25 is logged on (blank password,
vm/security_lab.py's cue), then:
  Luna desktop -> apply XP25 Aero (probe, SetSystemVisualStyle) -> desktop, Notepad, Control
  Panel over Notepad, Start menu, Display Properties (Themes, Appearance), maximize, restore,
  minimize, desktop context menu, Explorer -> Luna again -> Windows Classic -> XP25 Aero again
  -> turned off from the Start menu (a run counts only with the guest's own shutdown).
Theme switches are judged by the probe's COM1 results (XP25_AERO_APPLY / _CLASSIC / _CURRENT),
not by pixels; the screenshots are the visual record.

  aero_visual.py --image IMG --iso aero-install.iso --name RUN [--cpus 1|2] [--accel kvm|tcg]"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'vm'))
import xp_lab as lab                      # noqa: E402
import browser_wait_shutdown as session   # noqa: E402

RUNS = ROOT / '.work/aero-20261124/runs'
STYLE = r'C:\WINDOWS\Resources\Themes\XP25Aero\XP25Aero.msstyles'
LUNA = r'C:\WINDOWS\Resources\Themes\Luna\luna.msstyles'
ACTIVE_RUN = None


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def retain_failure(run, error):
    """Stop only this disposable guest; preserve the disk, log and last display as a failure."""
    record = {'error': str(error), 'normal_shutdown': False,
              'utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    os.chdir(run)
    try:
        with lab.QMP() as q:
            record['qemu_status'] = q.call('query-status')
            lab.screen(q, 'failure')
            q.call('quit')
        for _ in range(100):
            check = subprocess.run(['qemu-img', 'check', 'disk.qcow2'], capture_output=True)
            if check.returncode == 0:
                break
            time.sleep(.1)
        (run / 'failure-image-check.log').write_bytes(check.stdout + check.stderr)
        if check.returncode == 0:
            (run / 'disk.qcow2').chmod(0o444)
            record['disk_sha256'] = sha(run / 'disk.qcow2')
    except Exception as cleanup_error:
        record['cleanup_error'] = str(cleanup_error)
    (run / 'failure.json').write_text(json.dumps(record, indent=2) + '\n')


def normalized_theme(value):
    # ThemeManager persists DllName as REG_EXPAND_SZ. The recorded images use C:\WINDOWS.
    return (value or '').lower().replace('%systemroot%', r'c:\windows')


def result_checks(result):
    checks = {key: result.get(key) == '0x00000000' for key in
              ('apply_aero', 'apply_luna', 'classic', 'apply_aero_again')}
    expected = ('active|' + STYLE + '|Aero|NormalSize').lower()
    for key in ('current_aero', 'current_final'):
        checks[key] = normalized_theme(result.get(key)) == expected
    checks['current_luna'] = normalized_theme(result.get('current_luna')) == (
        'active|' + LUNA + '|NormalColor|NormalSize').lower()
    checks['current_classic'] = (result.get('current_classic') or '').startswith('inactive|')
    for style in ('aero', 'luna', 'classic'):
        perf = re.fullmatch(r'frame_us:(\d+) resize_us:(\d+) n:200', result.get('perf_' + style) or '')
        checks['perf_' + style] = bool(perf and all(int(x) > 0 for x in perf.groups()))
        checks['mem_' + style] = bool(re.fullmatch(r'commit_kb:\d+ avail_phys_kb:\d+', result.get('mem_' + style) or ''))
    checks['normal_shutdown'] = result.get('normal_shutdown') is True
    checks['installed_from_cd'] = result.get('installed_from_cd') is True
    return checks


def serial(run):
    return (run / 'serial.log').read_text(errors='replace') if (run / 'serial.log').exists() else ''


class Session:
    def __init__(self, run, q, scale):
        self.run, self.q, self.scale, self.shots, self.steps = run, q, scale, [], []

    def wait(self, seconds):
        end = time.time() + seconds * self.scale
        while time.time() < end:
            time.sleep(1)
            self.q.call('query-status')
            for event in self.q.events:
                lab.record({'event': event})
                if event.get('event') in ('SHUTDOWN', 'RESET', 'GUEST_PANICKED'):
                    raise RuntimeError('guest stopped during the scenario: ' + json.dumps(event))
            self.q.events.clear()

    def shot(self, name):
        self.shots.append(lab.screen(self.q, name))

    def key(self, *names, pause=0.6):
        for n in names:
            lab.key(self.q, n)
            time.sleep(pause)

    def run_cmd(self, command, settle):
        lab.key(self.q, 'shift')
        lab.key(self.q, 'meta_l-r')
        time.sleep(2 * self.scale)
        lab.key(self.q, 'ctrl-a')
        lab.type_text(self.q, command)
        lab.key(self.q, 'ret')
        self.steps.append(command)
        self.wait(settle)

    def probe(self, args, marker, timeout=60, full=False):
        before = serial(self.run).count(marker + '=')
        self.run_cmd('D:\\aero_probe.exe ' + args, 3)
        end = time.time() + timeout * self.scale
        while time.time() < end:
            text = serial(self.run)
            if text.count(marker + '=') > before:
                value = re.findall(re.escape(marker) + (r'=([^\r\n]+)' if full else r'=(\S+)'), text)[-1].strip()
                lab.record({'probe': args, 'marker': marker, 'value': value})
                return value
            self.wait(1)
        return None


def logon(run, q, scale, timeout=600, user=None):
    """One XP25 logon (blank password) at the MSGINA dialog; returns when no prompt has followed for 60 s."""
    deadline, attempts, handled, sent_at = time.time() + timeout * scale, 0, -1, 0.0
    while time.time() < deadline:
        time.sleep(2)
        q.call('query-status')
        q.events.clear()
        events = session.winlogon_events(serial(run))
        marks = {n: max((i for i, e in enumerate(events) if e == n), default=-1)
                 for n in ('gina_dialog_edit_1503_enabled_1_visible_1', 'gina_logged_out_result', 'session_interactive')}
        prompt = marks['gina_dialog_edit_1503_enabled_1_visible_1']
        idle = prompt > marks['gina_logged_out_result'] and prompt > marks['session_interactive']
        if idle and handled == prompt and time.time() - sent_at > 90 * scale:
            handled = -1
        if idle and handled != prompt:
            time.sleep(2)
            if user:
                lab.key(q, 'alt-u')
                lab.key(q, 'ctrl-a')
                lab.type_text(q, user)
            for name in ('alt-p', 'end', 'shift-home', 'delete', 'ret'):
                lab.key(q, name)
            attempts += 1
            handled, sent_at = prompt, time.time()
            lab.record({'logon_keys_sent': attempts})
            if attempts > 6:
                raise RuntimeError('logon keys not accepted')
        elif attempts and marks['session_interactive'] > marks['gina_logged_out_result'] and time.time() - sent_at > 60 * scale:
            return attempts
    raise TimeoutError('logon')


def main():
    global ACTIVE_RUN
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--image', type=Path, required=True)
    p.add_argument('--iso', type=Path, required=True)
    p.add_argument('--name', required=True)
    p.add_argument('--cpus', type=int, choices=(1, 2), default=1)
    p.add_argument('--accel', choices=('kvm', 'tcg'), default='kvm')
    p.add_argument('--mp-kernel', type=Path, help='source-built MP kernel, required for two vCPUs')
    p.add_argument('--mp-hal', type=Path, help='matching MP HAL, required for two vCPUs')
    p.add_argument('--install', action='store_true', help='run the CD installer (aero-setup.cmd) before applying the style')
    p.add_argument('--standard-user', action='store_true', help='install as XP25, create AeroTest in this overlay, restart and test as that standard user')
    p.add_argument('--applications', action='store_true', help='also inspect Paint, Solitaire and Pinball, including a full-screen request')
    p.add_argument('--remove', action='store_true', help='after the scenario, restore Luna and remove Aero using the CD script')
    p.add_argument('--smoke', action='store_true', help='only desktop, Notepad, theme restoration and measurements (for the MP/TCG matrix)')
    a = p.parse_args()
    image = a.image.resolve()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', a.name):
        p.error('a simple fresh run name is required')
    if image.stat().st_mode & 0o222:
        p.error('the engineering image must be frozen (read-only)')
    if a.cpus == 2 and not (a.mp_kernel and a.mp_hal):
        p.error('two vCPUs require --mp-kernel and --mp-hal; the image ships a UP kernel')
    if a.cpus == 1 and (a.mp_kernel or a.mp_hal):
        p.error('MP replacements are only valid with --cpus 2')
    if a.standard_user and not a.install:
        p.error('--standard-user requires --install before switching accounts')
    if a.standard_user and a.remove:
        p.error('removal requires the administrator scenario')
    if a.smoke and a.applications:
        p.error('--applications requires the full visual scenario')
    run = RUNS / a.name
    run.mkdir(parents=True, exist_ok=False)
    ACTIVE_RUN = run
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image), str(run / 'disk.qcow2')], check=True)
    replacements = {}
    if a.cpus == 2:
        offline = run / 'offline'
        offline.mkdir()
        previous = Path.cwd()
        os.chdir(offline)
        try:
            with lab.partition(run / 'disk.qcow2', True) as device:
                for name, source in (('xp25krnl.exe', a.mp_kernel), ('xp25hal.dll', a.mp_hal)):
                    source = (previous / source).resolve()
                    if not source.is_relative_to(ROOT / '.work'):
                        p.error('MP inputs must be private .work/ files')
                    target = '/WINDOWS/system32/' + name
                    lab.run(['ntfscp', device, source, target])
                    if hashlib.sha256(lab.run(['ntfscat', device, target])).hexdigest() != sha(source):
                        raise RuntimeError('MP replacement readback failed: ' + target)
                    replacements[target] = {'source': str(source), 'sha256': sha(source)}
        finally:
            os.chdir(previous)
    command = ['qemu-system-i386', '-name', a.name,
               '-machine', 'pc-i440fx-8.2' + (',kernel-irqchip=on' if a.accel == 'kvm' else ''),
               '-accel', 'kvm' if a.accel == 'kvm' else 'tcg,thread=single', '-cpu', 'qemu32', '-m', '1024',
               '-smp', str(a.cpus), '-nodefaults', '-nic', 'none', '-vga', 'std', '-usb', '-device', 'usb-tablet',
               '-display', 'none', '-monitor', 'none', '-qmp', 'unix:qmp.sock,server=on,wait=off',
               '-serial', 'file:serial.log', '-rtc', 'base=localtime',
               '-drive', 'file=disk.qcow2,format=qcow2,if=ide,index=0',
               '-drive', 'file=%s,format=raw,readonly=on,if=ide,index=2,media=cdrom' % a.iso.resolve(),
               '-boot', 'order=c', '-pidfile', 'qemu.pid', '-no-reboot', '-no-shutdown', '-S', '-daemonize']
    (run / 'inputs.json').write_text(json.dumps({'image': str(image), 'iso': str(a.iso.resolve()), 'cpus': a.cpus,
                                                 'image_sha256': sha(image), 'iso_sha256': sha(a.iso),
                                                 'replacements': replacements,
                                                 'mode': 'tcg' if a.accel == 'tcg' else ('mp' if a.cpus == 2 else 'up'),
                                                 'command': command}, indent=2) + '\n')
    subprocess.run(command, cwd=run, check=True)
    os.chdir(run)
    scale = 4 if a.accel == 'tcg' else 1
    result = {'name': a.name, 'accel': a.accel, 'cpus': a.cpus, 'started': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    with lab.QMP() as q:
        q.call('cont')
        result['logon_attempts'] = logon(run, q, scale)
        s = Session(run, q, scale)
        # Lab hardware only: XP has no driver for QEMU's VGA (PCI 1234:1111) and opens the Found New
        # Hardware wizard after each logon in this profile; it is cancelled so it does not take the focus.
        s.wait(40)
        s.key('esc', 'esc', pause=2 * scale)
        s.shot('01-luna-desktop')
        if a.install:
            before = serial(run).count('XP25_AERO_SETUP_DONE')
            s.run_cmd('D:\\aero-setup.cmd', 5)
            end = time.time() + 180 * scale
            while serial(run).count('XP25_AERO_SETUP_DONE') <= before and time.time() < end:
                s.wait(2)
            result['installed_from_cd'] = serial(run).count('XP25_AERO_SETUP_DONE') > before
            copies = {key: re.findall(key + r'=(\S+)', serial(run))[-1:]
                      for key in ('XP25_AERO_COPY_STYLE', 'XP25_AERO_COPY_THEME', 'XP25_AERO_COPY_WALLPAPER')}
            result['install_copies'] = copies
            if not result['installed_from_cd'] or any(values != ['0'] for values in copies.values()):
                raise RuntimeError('the guest installer did not copy every payload: ' + str(copies))
        if a.standard_user:
            s.run_cmd('cmd /c net user AeroTest "" /add', 10)
            q.call('set-action', {'reboot': 'reset', 'shutdown': 'pause'})
            for key, pause in (('ctrl-esc', 2), ('u', 3), ('r', 1)):
                lab.key(q, key)
                time.sleep(pause * scale)
            deadline = time.time() + 180 * scale
            while time.time() < deadline:
                q.call('query-status')
                if any(e.get('event') == 'RESET' and e.get('data', {}).get('guest') for e in q.events):
                    q.events.clear()
                    break
                time.sleep(2)
            else:
                raise RuntimeError('standard-user preparation did not restart')
            result['standard_logon_attempts'] = logon(run, q, scale, user='AeroTest')
            s.wait(40)
            s.key('esc', 'esc', pause=2 * scale)
            result['identity'] = s.probe('identity', 'XP25_AERO_IDENTITY', full=True)
            if result['identity'] != 'standard|AeroTest':
                raise RuntimeError('the test is not running as the standard account: ' + str(result['identity']))
            s.shot('01b-standard-desktop')
        result['apply_aero'] = s.probe('apply %s Aero NormalSize' % STYLE, 'XP25_AERO_APPLY')
        if result['apply_aero'] != '0x00000000':
            raise RuntimeError('XP25 Aero was not applied: ' + str(result['apply_aero']))
        s.wait(10)
        s.shot('02-aero-desktop')
        s.run_cmd('notepad', 6)
        s.shot('03-notepad')
        if not a.smoke:
            s.run_cmd('control', 10)
            s.shot('04-control-panel')
            s.key('ctrl-esc', pause=3 * scale)
            s.shot('05-start-menu')
            s.key('esc')
            s.run_cmd('desk.cpl', 8)
            s.shot('06-display-themes')
            s.key('ctrl-tab', 'ctrl-tab', 'ctrl-tab', pause=1.5 * scale)
            s.shot('07-display-appearance')
            s.key('ctrl-tab', pause=1.5 * scale)
            s.shot('07b-display-settings')
            s.key('esc', pause=2 * scale)
            s.key('alt-spc', 'x', pause=1.5 * scale)
            s.wait(3)
            s.shot('08-maximized')
            s.key('alt-spc', 'r', pause=1.5 * scale)
            s.wait(3)
            s.shot('09-restored')
            s.key('alt-spc', 'n', pause=1.5 * scale)
            s.wait(3)
            s.shot('10-minimized')
            s.key('meta_l-d', pause=2 * scale)
            s.key('shift-f10', pause=2 * scale)
            s.shot('11-context-menu')
            s.key('esc')
            s.run_cmd('explorer C:\\', 10)
            s.shot('12-explorer')
            s.run_cmd('timedate.cpl', 8)
            s.shot('12b-date-time')
            s.key('esc', pause=2 * scale)
            s.run_cmd('explorer /e,C:\\WINDOWS', 10)
            s.shot('12c-explorer-tree')
            if a.applications:
                for app, label in (('mspaint', 'paint'), ('sol', 'solitaire'),
                                   (r'"C:\Program Files\Windows NT\Pinball\pinball.exe"', 'pinball')):
                    s.run_cmd(app, 15)
                    s.shot('12d-' + label)
                    if label == 'pinball':
                        s.key('f4', pause=10 * scale)
                        s.shot('12e-pinball-fullscreen-request')
                        s.key('f4', pause=5 * scale)
                    s.key('alt-f4', pause=3 * scale)
                    s.key('esc')
        result['current_aero'] = s.probe('current', 'XP25_AERO_CURRENT', full=True)
        result['perf_aero'] = s.probe('perf 200', 'XP25_AERO_PERF', 120, full=True)
        result['mem_aero'] = s.probe('mem', 'XP25_AERO_MEM', full=True)
        result['apply_luna'] = s.probe('apply %s NormalColor NormalSize' % LUNA, 'XP25_AERO_APPLY')
        if result['apply_luna'] != '0x00000000':
            raise RuntimeError('Luna was not restored: ' + str(result['apply_luna']))
        s.wait(10)
        s.shot('13-luna-restored')
        result['current_luna'] = s.probe('current', 'XP25_AERO_CURRENT', full=True)
        result['perf_luna'] = s.probe('perf 200', 'XP25_AERO_PERF', 120, full=True)
        result['mem_luna'] = s.probe('mem', 'XP25_AERO_MEM', full=True)
        result['classic'] = s.probe('classic', 'XP25_AERO_CLASSIC')
        if result['classic'] != '0x00000000':
            raise RuntimeError('Classic was not restored: ' + str(result['classic']))
        s.wait(10)
        s.shot('14-classic')
        result['current_classic'] = s.probe('current', 'XP25_AERO_CURRENT', full=True)
        result['perf_classic'] = s.probe('perf 200', 'XP25_AERO_PERF', 120, full=True)
        result['mem_classic'] = s.probe('mem', 'XP25_AERO_MEM', full=True)
        result['apply_aero_again'] = s.probe('apply %s Aero NormalSize' % STYLE, 'XP25_AERO_APPLY')
        s.wait(10)
        s.shot('15-aero-again')
        result['current_final'] = s.probe('current', 'XP25_AERO_CURRENT', full=True)
        if a.remove:
            before = serial(run).count('XP25_AERO_REMOVE=')
            s.run_cmd('D:\\aero-remove.cmd', 10)
            end = time.time() + 60 * scale
            while serial(run).count('XP25_AERO_REMOVE=') <= before and time.time() < end:
                s.wait(1)
            found = re.findall(r'XP25_AERO_REMOVE=(\S+)', serial(run))
            result['removal'] = found[-1] if found else None
            result['current_removed'] = s.probe('current', 'XP25_AERO_CURRENT', full=True)
            result['remaining_styles'] = s.probe('enum', 'XP25_AERO_ENUM_COUNT')
            s.shot('16-luna-after-removal')
        result['screenshots'] = [Path(x).name for x in s.shots]
        result['commands'] = s.steps
        # Turn off from the Start menu; the guest's own shutdown is the only accepted end.
        for attempt in range(6):
            for name, pause in (('esc', 1), ('ctrl-esc', 2), ('u', 3), ('u', 1)):
                lab.key(q, name)
                time.sleep(pause * scale)
            end = time.time() + 120 * scale
            done = False
            while time.time() < end and not done:
                q.call('query-status')
                for event in list(q.events):
                    lab.record({'event': event})
                    if session.shutdown_event(run, event):
                        done = True
                q.events.clear()
                time.sleep(2)
            if done:
                break
        else:
            raise RuntimeError('the guest did not turn off')
    subprocess.run([sys.executable, str(ROOT / 'vm/xp_lab.py'), str(run), 'finish'], check=True)
    result['normal_shutdown'] = True
    result['checks'] = result_checks(result)
    if a.remove:
        result['checks']['removal'] = result.get('removal') == '0'
        result['checks']['removal_restores_luna'] = normalized_theme(result.get('current_removed')) == (
            'active|' + LUNA + '|NormalColor|NormalSize').lower()
        result['checks']['removal_leaves_luna'] = result.get('remaining_styles') == '1'
    if not a.install:
        del result['checks']['installed_from_cd']
    ok = all(result['checks'].values())
    result['verdict'] = 'pass' if ok else 'fail'
    (run / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0 if ok else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        if ACTIVE_RUN is not None:
            retain_failure(ACTIVE_RUN, error)
        raise
