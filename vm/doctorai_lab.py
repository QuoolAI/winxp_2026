#!/usr/bin/env python3
"""Guest checks for the IPv4-network-free DoctorAI preview."""
import argparse
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
from http.server import HTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

import aero_visual as av
from pinball_lab import power_off
from quoolai_lab import QuoolLab

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def local_analyst(directory, model_port=None, external=None):
    location = ROOT / 'components/doctorai/server'
    if external:
        if not external.startswith('https://127.0.0.1:') or not os.environ.get('DOCTORAI_CLIENT_TOKEN'):
            raise ValueError('the paired lab expects an authenticated local TLS forward')
        yield location, os.environ.copy(), external
        return
    tokens = secrets.token_hex(32)
    clients = directory/'relay-clients.json'
    clients.write_text(json.dumps({'guest': hashlib.sha256(tokens.encode()).hexdigest()}))
    clients.chmod(0o600)
    with HTTPServer(('127.0.0.1', 0), None) as probe:
        port = probe.server_port
    location = ROOT / 'components/doctorai/server'
    env = {**os.environ, 'DOCTORAI_MODEL_URL': '', 'DOCTORAI_MODEL_KEY': '', 'DOCTORAI_CLIENT_TOKEN': tokens}
    if model_port:
        env['DOCTORAI_MODEL_URL'] = f'http://127.0.0.1:{model_port}/v1/chat/completions'
        env['DOCTORAI_MODEL'] = 'xp25-local'
    url = f'http://127.0.0.1:{port}'
    with (directory/'analyst.log').open('w') as analyst_log:
        with subprocess.Popen([sys.executable, str(location/'doctor.py'), '--port', str(port),
                '--clients', str(clients), '--database', str(directory/'relay-incidents.sqlite')],
                env=env, stdout=analyst_log, stderr=subprocess.STDOUT) as service:
            try:
                for _ in range(100):
                    conn = HTTPConnection('127.0.0.1', port, timeout=1)
                    try:
                        conn.request('GET', '/v1/incidents')
                        if conn.getresponse().status == 401:
                            break
                    except (ConnectionRefusedError, TimeoutError):
                        time.sleep(.05)
                    finally:
                        conn.close()
                else:
                    raise RuntimeError('local analyst never became ready')
                yield location, env, url
            finally:
                service.terminate()
                service.wait(timeout=10)


def relay_observation(session, directory, model_port, external=None):
    socket_path = directory/'doctor.sock'
    with local_analyst(directory, model_port, external) as (location, env, url):
        command = [sys.executable, str(location/'doctor_relay.py'), '--socket', str(socket_path),
                   '--server', url]
        (directory/'relay-command.json').write_text(json.dumps(command, indent=2)+'\n')
        with (directory/'relay-receipt.log').open('w') as log:
            with subprocess.Popen(command, env=env, stdout=log, stderr=subprocess.STDOUT) as relay:
                try:
                    # The guest monitor observes its real local state and writes COM2.
                    start = len(session.serial())
                    session.command('DoctorAI.exe --receipt-test')
                    session.expect('DOCTORAI_ANALYST_RECEIPT=PASS', start, timeout=140)
                    if relay.poll() is not None:
                        raise RuntimeError('relay exited before receipt verification')
                    session.shot('doctorai-receipt')
                finally:
                    if relay.poll() is None:
                        relay.terminate()
                        relay.wait(timeout=5)
        result = subprocess.check_output([sys.executable, str(location/'doctorctl.py'),
                                          '--server', url, 'review'], env=env)
        review = json.loads(result)
        receipts = [json.loads(row)['doctorai_incident_id'] for row in
                    (directory/'relay-receipt.log').read_text().splitlines()]
        if (not review['incidents'] or review['incidents'][0]['id'] not in receipts
                or review['incidents'][0]['assessment']['automatic_action'] is not None):
            raise RuntimeError('the serialized observation did not produce the expected incident')
        if (model_port or external) and not any(i['assessment']['model_status'] == 'responded' for i in review['incidents']):
            raise RuntimeError('missing configured model response')
        (directory/'relay-review.json').write_bytes(result)


def test(image, output, accel, cpus, relay, model_port=None, external=None):
    if any(not path.is_relative_to(ROOT/'.work') for path in (image, output)):
        raise ValueError('use private .work files')
    manifest = json.loads((image.parent/'image.json').read_text())
    if image.stat().st_mode & 0o222 or av.sha(image) != manifest['disk_sha256']:
        raise ValueError('expected a verified frozen candidate')
    if cpus == 2 and 'xp25hal.dll' not in manifest['files']:
        raise ValueError('MP requires its matching HAL and kernel in the image')
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    os.chdir(output)
    av.lab.run(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', image, 'disk.qcow2'])
    args = ['qemu-system-i386', '-name', output.name, '-machine', 'pc-i440fx-8.2',
            '-accel', accel if accel == 'kvm' else 'tcg,thread=single', '-cpu', 'qemu32',
            '-m', '768', '-smp', str(cpus), '-nodefaults', '-nic', 'none', '-vga', 'std',
            '-display', 'none', '-monitor', 'none', '-qmp', 'unix:qmp.sock,server=on,wait=off',
            '-serial', 'file:serial.log', '-drive', 'file=disk.qcow2,format=qcow2,if=ide',
            '-rtc', 'base=localtime', '-pidfile', 'qemu.pid', '-no-reboot', '-no-shutdown', '-daemonize']
    if relay:
        args.extend(['-serial', 'unix:doctor.sock,server=on,wait=off'])
    (output/'inputs.json').write_text(json.dumps({'command': args, 'image': str(image),
        'image_sha256': manifest['disk_sha256'], 'script_sha256': av.sha(Path(__file__))}, indent=2)+'\n')
    subprocess.run(args, check=True)
    checks = {}
    scale = 2 if accel == 'tcg' else 1
    try:
        with av.lab.QMP() as q:
            checks['logon_attempts'] = av.logon(output, q, scale)
            session = QuoolLab(output, q, scale)
            session.ui.key('esc', 'esc')
            started = time.monotonic()
            # One test process emits all three results, including its reversible
            # registry transaction. Flushes can be slow on a busy host disk.
            session.command('DoctorAI.exe --self-test')
            session.expect('DOCTORAI_SELFTEST=PASS',timeout=85)
            session.expect('DOCTORAI_POLICY_ROUNDTRIP=PASS',timeout=3)
            checks['process_registry_and_review_selftest'] = True
            checks['script_observed_ms'] = round((time.monotonic()-started)*1000)
            session.command('control DoctorAI.cpl')
            session.command('DoctorAI.exe --status-test', 'DOCTORAI_STATUS=VISIBLE')
            checks['control_panel_launch'] = True
            session.shot('doctorai-status')
            mark=len(session.serial())
            session.command('control MerlinAI.cpl')
            session.command('DoctorAI.exe --center-test','DOCTORAI_CENTER=VISIBLE')
            session.shot('xp25-security-center')
            session.ui.key('esc')
            checks['health_and_updates_security_center']=True
            if relay:
                started = time.monotonic()
                relay_observation(session, output, model_port, external)
                checks['com2_relay_to_local_analyst'] = True
                checks['script_relay_observed_ms'] = round((time.monotonic()-started)*1000)
            power_off(session.ui)
            checks['guest_shutdown'] = True
            q.call('quit')
        (output/'image-check.log').write_bytes(av.lab.run(['qemu-img', 'check', 'disk.qcow2']))
        (output/'disk.qcow2').chmod(0o444)
    except Exception as error:
        av.retain_failure(output, error)
        raise
    finally:
        (output/'checks.json').write_text(json.dumps(checks, indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--accel', choices=('kvm', 'tcg'), default='kvm')
    parser.add_argument('--cpus', choices=(1, 2), type=int, default=1)
    parser.add_argument('--relay', action='store_true')
    parser.add_argument('--model-port', type=int, help='private loopback model named xp25-local')
    parser.add_argument('--analyst-url',help='private forwarded TLS endpoint of the separate analysis guest')
    args = parser.parse_args()
    test(args.image.resolve(), args.output.resolve(), args.accel, args.cpus, args.relay, args.model_port, args.analyst_url)
