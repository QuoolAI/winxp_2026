#!/usr/bin/env python3
"""Build a private NoCloud seed and fresh DoctorAI server disk from a local image."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

from install_branding_overlay import sha

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT/'components/doctorai/server'
sys.path.insert(0, str(SERVER))
from doctor import MAX_BODY, validate

UNIT = """[Unit]
Description=DoctorAI behavioral analysis
After=network.target

[Service]
User=doctorai
Group=doctorai
StateDirectory=doctorai
EnvironmentFile=-/etc/doctorai/model.env
ExecStart=/usr/bin/python3 /opt/doctorai/doctor.py --database /var/lib/doctorai/incidents.sqlite --clients /etc/doctorai/clients.json
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
UMask=0077
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""
SMOKE = """import json, time
from http.client import HTTPConnection
from pathlib import Path

tokens = json.loads(Path('/root/doctorai-test-tokens.json').read_text())
def call(method, route, name, payload=None):
    conn = HTTPConnection('127.0.0.1',8785,timeout=3)
    try:
        conn.request(method,route,json.dumps(payload) if payload is not None else None,
                     {'Authorization':'Bearer '+tokens[name], 'Content-Type':'application/json'})
        response=conn.getresponse()
        return response.status,json.loads(response.read())
    finally:
        conn.close()

for _ in range(30):
    try:
        if call('GET','/v1/incidents','first')[0] == 200:
            break
    except OSError:
        time.sleep(1)
else:
    raise RuntimeError('DoctorAI service never accepted authenticated requests')

sample=json.loads(Path('/root/doctorai-test-observation.json').read_text())
code, reply=call('POST','/v1/investigations','first',sample)
assert code==201 and reply['assessment']['classification']=='suspicious'\nassert reply['assessment']['model_classification']=='malicious'
assert reply['assessment']['automatic_action'] is None
assert not call('GET','/v1/incidents','second')[1]['incidents']
route='/v1/incidents/'+str(reply['id'])+'/feedback'
assert call('POST',route,'second',{'decision':'expected_activity'})[0]==404
assert call('POST',route,'first',{'decision':'expected_activity'})[0]==200
assert call('GET','/v1/incidents','first')[1]['incidents'][0]['feedback']=='expected_activity'
print('DOCTORAI_SERVER_PASS',flush=True)
"""


MODEL_FIXTURE = """import json
from http.server import BaseHTTPRequestHandler, HTTPServer

class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        if self.path != '/v1/chat/completions':
            self.send_error(404)
            return
        raw=self.rfile.read(int(self.headers['Content-Length']))
        data=json.loads(json.loads(raw)['messages'][1]['content'])
        answer={'classification':'malicious','evidence':list(data['observations'])[:1],
                'explanation':'This is a deterministic fixture answer.','next_step':'review'}
        body=json.dumps({'choices':[{'message':{'content':json.dumps(answer)}}]}).encode()
        self.send_response(200)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)

HTTPServer(('127.0.0.1',8786),Fixture).serve_forever()
"""


def generate(base, expected, output, test, observation):
    if not output.is_relative_to(ROOT/'.work') or '.work' not in base.parts or sha(base) != expected:
        raise ValueError('use a private output and a verified local server image')
    if observation and not test:
        raise ValueError('the observation input is for the smoke test only')
    data = {'schema': 1, 'seconds': 60, 'sensors': dict.fromkeys(
        ['process', 'run_key', 'protected_files', 'security_log'], 'available'),
        'signals': {'process_start': 1}}
    if observation:
        with observation.open('rb') as source:
            sample = source.read(MAX_BODY + 1)
        if len(sample) > MAX_BODY:
            raise ValueError('oversize fixture observation')
        data = validate(json.loads(sample))
    if test and not any(data['signals'].values()):
        raise ValueError('the smoke test requires a positive observation')
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    staged_base = output/'base.qcow2'
    shutil.copyfile(base, staged_base)
    if sha(staged_base) != expected:
        raise ValueError('server image copy mismatch')
    staged_base.chmod(0o400)
    seed = output/'seed'
    seed.mkdir(mode=0o700)
    clients = {name: secrets.token_hex(32) for name in ('first', 'second')}
    client_file = output/'client-tokens.json'
    client_file.write_text(json.dumps(clients, indent=2)+'\n')
    client_file.chmod(0o600)
    hashed = {name: hashlib.sha256(token.encode()).hexdigest() for name, token in clients.items()}
    write_files = []

    def text(path, content, owner='root:root', permissions='0644'):
        write_files.append(
            {'path': path, 'owner': owner, 'permissions': permissions, 'defer': True, 'encoding': 'b64',
             'content': base64.b64encode(content.encode()).decode()})

    for path in SERVER.glob('*.py'):
        text('/opt/doctorai/'+path.name, path.read_text())
    text('/etc/systemd/system/doctorai.service', UNIT)
    text('/etc/doctorai/clients.json', json.dumps(hashed), 'doctorai:doctorai', '0600')
    commands = [['systemctl', 'daemon-reload'], ['systemctl', 'enable', '--now', 'doctorai.service']]
    if test:
        text('/root/doctorai-test-observation.json', json.dumps(data), permissions='0600')
        text('/opt/doctorai/mock.py', MODEL_FIXTURE)
        text('/etc/doctorai/model.env',
             'DOCTORAI_MODEL_URL=http://127.0.0.1:8786/v1/chat/completions\nDOCTORAI_MODEL=fixture\n',
             'doctorai:doctorai', '0600')
        text('/etc/systemd/system/doctorai-fixture.service', """[Unit]
Description=DoctorAI loopback response fixture
[Service]
User=doctorai
ExecStart=/usr/bin/python3 /opt/doctorai/mock.py
NoNewPrivileges=yes
""")
        commands.insert(1, ['systemctl', 'start', 'doctorai-fixture.service'])
        text('/root/doctorai-test-tokens.json', json.dumps(clients), permissions='0600')
        text('/root/doctorai-smoke.py', SMOKE, permissions='0600')
        commands.append(['sh', '-c', 'python3 /root/doctorai-smoke.py >/dev/ttyS0 2>&1 || '
                         '{ journalctl -u doctorai.service -n 20 --no-pager >/dev/ttyS0; exit 1; }'])
    config = {
        'users': [{'name': 'doctorai', 'system': True, 'lock_passwd': True, 'shell': '/usr/sbin/nologin'}],
        'ssh_pwauth': False, 'disable_root': True, 'write_files': write_files, 'runcmd': commands
    }
    if test:
        config['power_state'] = {'mode': 'poweroff', 'delay': 'now', 'timeout': 90, 'condition': True}
    (seed/'user-data').write_text('#cloud-config\n'+json.dumps(config))
    (seed/'meta-data').write_text('instance-id: doctorai-'+secrets.token_hex(8)+'\nlocal-hostname: doctorai\n')
    (seed/'network-config').write_text('version: 2\nethernets: {}\n')
    commands = [
        ['genisoimage', '-quiet', '-J', '-r', '-V', 'CIDATA', '-o', str(output/'seed.iso'), str(seed)],
        ['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(staged_base),
         str(output/'disk.qcow2'), '6G']
    ]
    for command in commands:
        subprocess.run(command, check=True)
    os.chmod(output/'seed.iso', 0o600)
    result = {'commands': commands, 'base_sha256': expected, 'smoke_test_seed': test,
              'seed_sha256': sha(output/'seed.iso')}
    (output/'media.json').write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base', type=Path, required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--smoke-test', action='store_true')
    p.add_argument('--observation', type=Path)
    a = p.parse_args()
    generate(a.base.resolve(), a.sha256, a.output.resolve(), a.smoke_test, a.observation)
