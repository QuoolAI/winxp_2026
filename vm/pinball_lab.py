#!/usr/bin/env python3
"""Native Pinball mode-switch regression in a disposable, NIC-free XP25 guest.

Observe the mode and window from a detached native probe, so querying full screen
never opens a console and deactivates the game. A full-screen pass requires an
8-bit mode and a visible, borderless game window covering the screen. Each cycle
must return to the original desktop depth and a captioned Pinball window.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import aero_visual as av

ROOT = Path(__file__).resolve().parents[1]
FIELDS = {'width', 'height', 'bpp', 'pinball', 'left', 'top', 'right', 'bottom', 'style', 'pid'}


def displays(text):
    result = []
    for line in text.splitlines():
        if not line.startswith('XP25_AERO_DISPLAY='):
            continue
        values = dict(re.findall(r'([a-z_]+):(-?[0-9a-fA-F]+)', line))
        if set(values) != FIELDS:
            continue
        try:
            result.append({k: int(v, 16 if k == 'style' else 10) for k, v in values.items()})
        except ValueError:
            continue
    return result


def fullscreen(row):
    return (row['pinball'] == 1 and row['pid'] > 0 and row['bpp'] == 8
            and row['width'] >= 320 and row['height'] >= 200
            and row['left'] <= 0 and row['top'] <= 0
            and row['right'] >= row['width'] and row['bottom'] >= row['height']
            and row['style'] & 0x10000000 != 0 and row['style'] & 0x00c00000 == 0)


def windowed(row, depth):
    return (row['pinball'] == 1 and row['pid'] > 0 and row['bpp'] == depth
            and row['style'] & 0x00c00000 == 0x00c00000
            and row['right'] > row['left'] and row['bottom'] > row['top'])


def observe(s, predicate, before=0, timeout=90):
    deadline = time.monotonic() + timeout * s.scale
    while time.monotonic() < deadline:
        rows = displays(av.serial(s.run))
        for row in reversed(rows[before:]):
            if predicate(row):
                av.lab.record({'display_observation': row})
                return row
        s.wait(1)
    raise TimeoutError('native mode/window observation: ' + str(displays(av.serial(s.run))[-3:]))


def power_off(s):
    for attempt in range(3):
        for key, pause in [('esc', 1), ('ctrl-esc', 2), ('u', 3), ('u', 1)]:
            s.key(key, pause=pause * s.scale)
        deadline = time.monotonic() + 90 * s.scale
        while time.monotonic() < deadline:
            s.q.call('query-status')
            for event in list(s.q.events):
                if av.session.shutdown_event(s.run, event):
                    return
            s.q.events.clear()
            time.sleep(1)
    raise TimeoutError('guest-requested shutdown')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--image', type=Path, required=True)
    p.add_argument('--image-sha256', required=True)
    p.add_argument('--iso', type=Path, required=True)
    p.add_argument('--stage', action='append', default=[], metavar='/GUEST/PATH=FILE')
    p.add_argument('--cpus', type=int, choices=(1, 2), default=1)
    p.add_argument('--accel', choices=('kvm', 'tcg'), default='kvm')
    p.add_argument('--mp-kernel', type=Path)
    p.add_argument('--mp-hal', type=Path)
    p.add_argument('--cycles', type=int, default=3)
    p.add_argument('--themes', choices=('luna', 'aero', 'both'), default='both')
    p.add_argument('--dwell', type=int, default=5)
    a = p.parse_args()
    run, image, iso = a.output.resolve(), a.image.resolve(), a.iso.resolve()
    if not run.is_relative_to(ROOT / '.work') or run.exists():
        p.error('a fresh output under .work/ is required')
    if not image.is_relative_to(ROOT / '.work') or image.stat().st_mode & 0o222 or av.sha(image) != a.image_sha256:
        p.error('the input image must be frozen and match its SHA-256')
    if not iso.is_relative_to(ROOT / '.work') or not 1 <= a.cycles <= 20 or not 1 <= a.dwell <= 120:
        p.error('private ISO, 1..20 cycles and 1..120 seconds dwell required')
    if a.cpus == 2 and not (a.mp_kernel and a.mp_hal):
        p.error('two vCPUs require the matching MP kernel and HAL')
    staged = {}
    for item in a.stage:
        target, sep, source = item.partition('=')
        path = Path(source).resolve()
        if not sep or not target.startswith('/') or '..' in Path(target).parts or not path.is_relative_to(ROOT / '.work'):
            p.error('stage requires /guest/path=<private .work file>')
        staged[target] = path
    if a.cpus == 2:
        staged['/WINDOWS/system32/xp25krnl.exe'] = a.mp_kernel.resolve()
        staged['/WINDOWS/system32/xp25hal.dll'] = a.mp_hal.resolve()
    run.mkdir(parents=True)
    av.ACTIVE_RUN = run
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image), str(run / 'disk.qcow2')], check=True)
    os.chdir(run)
    replacements = {}
    if staged:
        (run / 'offline').mkdir()
        os.chdir(run / 'offline')
        with av.lab.partition(run / 'disk.qcow2', True) as device:
            for target, source in staged.items():
                old = av.lab.run(['ntfscat', device, target])
                before = run / 'originals' / target.lstrip('/')
                before.parent.mkdir(parents=True, exist_ok=True)
                before.write_bytes(old)
                av.lab.run(['ntfscp', device, source, target])
                assert av.lab.run(['ntfscat', device, target]) == source.read_bytes(), target
                replacements[target] = {'source': str(source), 'sha256': av.sha(source),
                                        'original_sha256': hashlib.sha256(old).hexdigest()}
        os.chdir(run)
    command = ['qemu-system-i386', '-name', run.name,
               '-machine', 'pc-i440fx-8.2' + (',kernel-irqchip=on' if a.accel == 'kvm' else ''),
               '-accel', 'kvm' if a.accel == 'kvm' else 'tcg,thread=single', '-cpu', 'qemu32',
               '-m', '1024', '-smp', str(a.cpus), '-nodefaults', '-nic', 'none', '-vga', 'std',
               '-usb', '-device', 'usb-tablet', '-display', 'none', '-monitor', 'none',
               '-qmp', 'unix:qmp.sock,server=on,wait=off', '-serial', 'file:serial.log',
               '-drive', 'file=disk.qcow2,format=qcow2,if=ide,index=0',
               '-drive', 'file=%s,format=raw,readonly=on,if=ide,index=2,media=cdrom' % iso,
               '-rtc', 'base=localtime', '-boot', 'order=c', '-pidfile', 'qemu.pid',
               '-no-reboot', '-no-shutdown', '-S', '-daemonize']
    (run / 'inputs.json').write_text(json.dumps({'image': str(image), 'image_sha256': a.image_sha256,
        'iso': str(iso), 'iso_sha256': av.sha(iso), 'replacements': replacements, 'command': command,
        'harness_sha256': av.sha(Path(__file__)), 'cycles_per_theme': a.cycles}, indent=2) + '\n')
    subprocess.run(command, cwd=run, check=True)
    result = {'cycles': [], 'themes': [], 'checks': {}}
    scale = 2 if a.accel == 'tcg' else 1
    with av.lab.QMP() as q:
        q.call('cont')
        result['logon_attempts'] = av.logon(run, q, 1, timeout=1200)
        s = av.Session(run, q, scale)
        s.wait(15)
        s.key('esc', 'esc', pause=2 * scale)
        start = av.serial(run).count('XP25_AERO_SETUP_DONE')
        s.run_cmd('D:\\aero-setup.cmd', 5)
        deadline = time.monotonic() + 180
        while av.serial(run).count('XP25_AERO_SETUP_DONE') <= start and time.monotonic() < deadline:
            s.wait(1)
        for key in ('STYLE', 'THEME', 'WALLPAPER'):
            values = re.findall('XP25_AERO_COPY_' + key + r'=(\S+)', av.serial(run))
            if not values or values[-1] != '0':
                raise RuntimeError('installer did not copy ' + key)
        if s.probe('watch-display', 'XP25_AERO_WATCH') != 'started':
            raise RuntimeError('detached display observer did not start')
        initial = observe(s, lambda row: row['bpp'] >= 16)
        result['initial_display'] = initial
        themes = ('luna', 'aero') if a.themes == 'both' else (a.themes,)
        game_started = False
        for theme in themes:
            style, color = (av.LUNA, 'NormalColor') if theme == 'luna' else (av.STYLE, 'Aero')
            if s.probe('apply %s %s NormalSize' % (style, color), 'XP25_AERO_APPLY') != '0x00000000':
                raise RuntimeError('theme selection failed: ' + theme)
            s.wait(3)
            choice = s.probe('current', 'XP25_AERO_CURRENT', full=True)
            if av.normalized_theme(choice) != ('active|' + style + '|' + color + '|NormalSize').lower():
                raise RuntimeError('theme selection did not persist: ' + str(choice))
            result['themes'].append({'theme': theme, 'current': choice})
            if not game_started:
                s.run_cmd(r'"C:\Program Files\Windows NT\Pinball\pinball.exe"', 10)
                observe(s, lambda row: windowed(row, initial['bpp']))
                game_started = True
            for cycle in range(1, a.cycles + 1):
                before = len(displays(av.serial(run)))
                s.key('f4', pause=1)
                full = observe(s, fullscreen, before)
                s.shot('%s-%02d-fullscreen' % (theme, cycle))
                if cycle == 1:
                    s.key('f2', pause=2)
                    q.hmp('sendkey spc 1500')
                    s.wait(2)
                    for key in ('z', 'slash', 'z', 'slash'):
                        s.key(key, pause=.5)
                s.wait(a.dwell)
                s.shot('%s-%02d-gameplay' % (theme, cycle))
                before = len(displays(av.serial(run)))
                s.key('f4', pause=1)
                restored = observe(s, lambda row: windowed(row, initial['bpp']), before)
                s.shot('%s-%02d-windowed' % (theme, cycle))
                result['cycles'].append({'theme': theme, 'cycle': cycle, 'full_screen': full, 'restored': restored})
                (run / 'observations.json').write_text(json.dumps(result, indent=2) + '\n')
        s.key('alt-f4', pause=2)
        if displays(av.serial(run))[-1]['pinball']:
            s.key('ret', pause=1)
        observe(s, lambda row: row['pinball'] == 0, timeout=30)
        if s.probe('stop-display', 'XP25_AERO_WATCH_STOP') != '0x00000000':
            raise RuntimeError('observer did not stop')
        power_off(s)
    subprocess.run([sys.executable, str(ROOT / 'vm/xp_lab.py'), str(run), 'finish'], check=True)
    result['checks'] = {'all_mode_cycles': len(result['cycles']) == a.cycles * len(themes),
                        'guest_shutdown': (run / 'guest-shutdown-event.json').exists(), 'pinball_closed': True}
    result['verdict'] = 'pass' if all(result['checks'].values()) else 'fail'
    (run / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
    return 0 if result['verdict'] == 'pass' else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as error:
        if av.ACTIVE_RUN is not None:
            av.retain_failure(av.ACTIVE_RUN, error)
        raise
