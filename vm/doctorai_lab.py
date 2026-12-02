#!/usr/bin/env python3
"""Guest checks for the IPv4-network-free DoctorAI preview."""
import argparse
from contextlib import ExitStack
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


@contextmanager
def connected_analyst(directory, model_port, external):
    with local_analyst(directory, model_port, external) as (location,env,url):
        command=[sys.executable,str(location/'doctor_relay.py'),'--socket',str(directory/'doctor.sock'),
                 '--server',url]
        (directory/'relay-command.json').write_text(json.dumps(command,indent=2)+'\n')
        with (directory/'relay-receipt.log').open('w') as log:
            with subprocess.Popen(command,env=env,stdout=log,stderr=subprocess.STDOUT) as relay:
                try:
                    yield location,env,url,relay
                finally:
                    if relay.poll() is None:
                        relay.terminate()
                        relay.wait(timeout=5)


def relay_observation(session,directory,connection,model_port,external,policy):
    location,env,url,relay=connection
    session.expect('DOCTORAI_ANALYST_RECEIPT=PASS',timeout=145)
    if policy: session.expect('DOCTORAI_LAB_UNDO=PASS',timeout=175)
    if relay.poll() is not None: raise RuntimeError('relay exited before receipt verification')
    session.shot('doctorai-receipt')
    deadline=time.monotonic()+150
    while True:
        result=subprocess.check_output([sys.executable,str(location/'doctorctl.py'),'--server',url,'review'],env=env)
        review=json.loads(result)
        (directory/'relay-review.json').write_bytes(result)
        incidents=review['incidents']
        if policy:
            if any(i.get('outcome')=='contained' for i in incidents):
                break
        elif not (model_port or external) or any(i['assessment']['model_status']=='responded' for i in incidents):
            break
        if time.monotonic()>=deadline or relay.poll() is not None:
            raise RuntimeError('no live model result for an XP observation in the allotted time')
        # The first sample establishes a baseline. Wait for actual changes.
        time.sleep(2)
    receipts = [json.loads(row)['doctorai_incident_id'] for row in
                (directory/'relay-receipt.log').read_text().splitlines()]
    if not any(i['id'] in receipts for i in review['incidents']):
        raise RuntimeError('the serialized observation did not produce the expected incident')
    if (model_port or external) and not any(i['assessment']['model_status'] == 'responded' for i in review['incidents']):
        raise RuntimeError('missing configured model response')
    if policy:
        if not any(i['id'] in receipts and i['assessment']['automatic_action']=='disable_enrolled_startup'
                   and i.get('outcome')=='contained' for i in review['incidents']):
            raise RuntimeError('missing recorded containment outcome')
    elif any(i['assessment']['automatic_action'] is not None for i in review['incidents']):
        raise RuntimeError('an aggregate observation unexpectedly triggered containment')
    (directory/'relay-review.json').write_bytes(result)


def test(image, output, accel, cpus, relay, model_port=None, external=None, policy_probe=None, corpus=None,
         performance=False, trust=False):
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
    # Launch exact commands from a test-only startup script. The baseline's
    # video hardware wizard can take focus partway through simulated typing.
    startup=output/'DoctorAILab.cmd'
    commands=['@echo off',r'start "" /wait "%SystemRoot%\system32\DoctorAI.exe" --self-test',
              r'start "" "%SystemRoot%\system32\control.exe" DoctorAI.cpl',
              ':status','ping -n 3 127.0.0.1 >nul',r'start "" /wait "%SystemRoot%\system32\DoctorAI.exe" --status-test',
              'if errorlevel 1 goto status',r'start "" "%SystemRoot%\system32\control.exe" MerlinAI.cpl',
              ':center','ping -n 3 127.0.0.1 >nul',r'start "" /wait "%SystemRoot%\system32\DoctorAI.exe" --center-test',
              'if errorlevel 1 goto center']
    if corpus:
        if not corpus.is_relative_to(ROOT/'.work'): raise ValueError('private corpus probe required')
        commands.append(r'start "" /wait C:\xp25\doctor_corpus.exe')
        if trust: commands.append(r'start "" /wait C:\xp25\doctor_corpus.exe --trust-ui')
        if performance: commands.append(r'start "" /wait C:\xp25\doctor_corpus.exe --benchmark')
    elif performance:
        raise ValueError('supply the native corpus probe for sensor measurements')
    if policy_probe:
        if not relay or not model_port or not policy_probe.is_relative_to(ROOT/'.work'):
            raise ValueError('policy exercise requires a private native probe and a local fixture model')
        commands.append(r'start "" C:\xp25\doctor_policy_probe.exe')
    if relay:
        commands.extend([':receipt',r'start "" /wait "%SystemRoot%\system32\DoctorAI.exe" --receipt-test','if errorlevel 1 goto receipt'])
    startup.write_bytes(('\r\n'.join(commands)+'\r\n').encode('ascii'))
    with av.lab.partition(output/'disk.qcow2',True) as device:
        if corpus:
            av.lab.run(['ntfscp','-t',device,corpus,'/xp25/doctor_corpus.exe'])
        if policy_probe:
            av.lab.run(['ntfscp','-t',device,policy_probe,'/xp25/doctor_policy_probe.exe'])
        av.lab.run(['ntfscp','-t',device,startup,
                    '/Documents and Settings/All Users/Start Menu/Programs/Startup/DoctorAILab.cmd'])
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
        with ExitStack() as resources:
            q=resources.enter_context(av.lab.QMP())
            connection=resources.enter_context(connected_analyst(output,model_port,external)) if relay else None
            checks['logon_attempts'] = av.logon(output, q, scale)
            session = QuoolLab(output, q, scale)
            started = time.monotonic()
            # One test process emits all three results, including its reversible
            # registry transaction. Flushes can be slow on a busy host disk.
            session.expect('DOCTORAI_SELFTEST=PASS',timeout=85)
            session.expect('DOCTORAI_POLICY_ROUNDTRIP=PASS',timeout=3)
            checks['process_registry_and_review_selftest'] = True
            if trust and not corpus:
                session.expect('DOCTORAI_PROGRAM_TRUST=PASS',timeout=8)
                checks['enroll_match_change_revoke_program_preference'] = True
            checks['selftest_observer_wait_ms'] = round((time.monotonic()-started)*1000)
            session.expect('DOCTORAI_STATUS=VISIBLE',timeout=75)
            checks['control_panel_launch'] = True
            session.shot('doctorai-status')
            session.expect('DOCTORAI_CENTER=VISIBLE',timeout=75)
            session.shot('xp25-security-center')
            session.ui.key('esc')
            checks['health_and_updates_security_center']=True
            if corpus:
                session.expect('DOCTORAI_CORPUS=PASS',timeout=100)
                fixtures={}
                for line in session.serial().splitlines():
                    if line.startswith('DOCTORAI_CORPUS '):
                        _,label,ms,raw=line.split(' ',3)
                        fixtures[label]={'observation':json.loads(raw),'elapsed_guest_ms':int(ms)}
                if len(fixtures)!=6: raise RuntimeError('incomplete guest workload evidence')
                (output/'corpus.json').write_text(json.dumps(fixtures,indent=2)+'\n')
                checks['controlled_unsigned_workloads']=len(fixtures)
                if trust:
                    session.expect('DOCTORAI_TRUST_IDENTITY_AND_UI=PASS',timeout=145)
                    checks['enroll_match_change_revoke_program_preference']=True
                    checks['program_preferences_dialog_add_and_remove']=True
            if performance:
                match=session.expect(r'DOCTORAI_PERFORMANCE (\{[^\r\n]+\})',timeout=60)
                metrics=json.loads(match[1])
                if metrics['captures']!=64 or not 0<=metrics['p50_us']<=metrics['p95_us']<=metrics['max_us']:
                    raise RuntimeError('inconsistent native capture timings')
                (output/'performance.json').write_text(json.dumps(metrics,indent=2)+'\n')
                checks['native_sensor_benchmark']=True
            if relay:
                started = time.monotonic()
                relay_observation(session,output,connection,model_port,external,bool(policy_probe))
                checks['com2_relay_to_local_analyst'] = True
                if policy_probe: checks['enrollment_corroborated_containment_undo']=True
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
    parser.add_argument('--policy-probe',type=Path)
    parser.add_argument('--corpus-probe',type=Path)
    parser.add_argument('--performance',action='store_true')
    parser.add_argument('--trust', action='store_true', help='require native per-user program identity tests')
    args = parser.parse_args()
    test(args.image.resolve(), args.output.resolve(), args.accel, args.cpus, args.relay, args.model_port, args.analyst_url,
         args.policy_probe.resolve() if args.policy_probe else None,
         args.corpus_probe.resolve() if args.corpus_probe else None,args.performance,args.trust)
