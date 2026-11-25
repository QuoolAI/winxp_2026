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
import importlib.util
import json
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

    def probe(self, args, marker, timeout=60):
        before = serial(self.run).count(marker + '=')
        self.run_cmd('D:\\aero_probe.exe ' + args, 3)
        end = time.time() + timeout * self.scale
        while time.time() < end:
            text = serial(self.run)
            if text.count(marker + '=') > before:
                return re.findall(re.escape(marker) + r'=(\S+)', text)[-1]
            self.wait(1)
        return None


def logon(run, q, scale, timeout=600):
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
            for name in ('alt-p', 'end', 'shift-home', 'delete', 'ret'):
                lab.key(q, name)
            attempts += 1
            handled, sent_at = prompt, time.time()
            lab.record({'logon_keys_sent': attempts})
            if attempts > 6:
                raise RuntimeError('logon keys not accepted')
        elif attempts and not idle and time.time() - sent_at > 60 * scale:
            return attempts
    raise TimeoutError('logon')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--image', type=Path, required=True)
    p.add_argument('--iso', type=Path, required=True)
    p.add_argument('--name', required=True)
    p.add_argument('--cpus', type=int, choices=(1, 2), default=1)
    p.add_argument('--accel', choices=('kvm', 'tcg'), default='kvm')
    p.add_argument('--install', action='store_true', help='run the CD installer (aero-setup.cmd) before applying the style')
    a = p.parse_args()
    image = a.image.resolve()
    if image.stat().st_mode & 0o222:
        p.error('the engineering image must be frozen (read-only)')
    run = RUNS / a.name
    run.mkdir(parents=True, exist_ok=False)
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image), str(run / 'disk.qcow2')], check=True)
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
                                                 'mode': 'tcg' if a.accel == 'tcg' else ('mp' if a.cpus == 2 else 'up'),
                                                 'command': command}, indent=2) + '\n')
    subprocess.run(command, cwd=run, check=True)
    import os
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
        result['apply_aero'] = s.probe('apply %s Aero NormalSize' % STYLE, 'XP25_AERO_APPLY')
        s.wait(10)
        s.shot('02-aero-desktop')
        s.run_cmd('notepad', 6)
        s.shot('03-notepad')
        s.run_cmd('control', 10)
        s.shot('04-control-panel')
        s.key('ctrl-esc', pause=3 * scale)
        s.shot('05-start-menu')
        s.key('esc')
        s.run_cmd('desk.cpl', 8)
        s.shot('06-display-themes')
        s.key('ctrl-tab', 'ctrl-tab', 'ctrl-tab', pause=1.5 * scale)
        s.shot('07-display-appearance')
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
        result['current_aero'] = s.probe('current', 'XP25_AERO_CURRENT')
        result['apply_luna'] = s.probe('apply %s NormalColor NormalSize' % LUNA, 'XP25_AERO_APPLY')
        s.wait(10)
        s.shot('13-luna-restored')
        result['classic'] = s.probe('classic', 'XP25_AERO_CLASSIC')
        s.wait(10)
        s.shot('14-classic')
        result['apply_aero_again'] = s.probe('apply %s Aero NormalSize' % STYLE, 'XP25_AERO_APPLY')
        s.wait(10)
        s.shot('15-aero-again')
        result['current_final'] = s.probe('current', 'XP25_AERO_CURRENT')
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
    ok = (result.get('apply_aero') == '0x00000000' and result.get('apply_luna') == '0x00000000'
          and result.get('classic') == '0x00000000' and result.get('apply_aero_again') == '0x00000000')
    result['verdict'] = 'pass' if ok else 'fail'
    (run / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
