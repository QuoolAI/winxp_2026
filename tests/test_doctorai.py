import hashlib
from io import BytesIO
import json
import os
import shutil
import socket
import ssl
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer

SERVER = Path(__file__).resolve().parents[1] / 'components/doctorai/server'
sys.path.insert(0, str(SERVER))
from doctor import DoctorServer, Handler, Model, POLICY_SIGNALS, SENSORS, Store, validate  # noqa: E402
from doctor_relay import acknowledgment, batches, forward, frames  # noqa: E402


def sample(signals=None):
    return {'schema': 1, 'seconds': 60, 'sensors': {key: 'available' for key in SENSORS},
            'signals': signals if signals is not None else {'process_start': 1}}


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.server.request_body = body
        payload = json.dumps({'choices': [{'message': {'content': json.dumps(self.server.result)}}]}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class DoctorTests(unittest.TestCase):
    def test_retried_receipt_and_concurrent_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            from contextlib import closing
            import sqlite3
            db=Path(tmp)/'cases'
            store=Store(db)
            obs=sample()
            decision={'automatic_action':None,'classification':'benign'}
            one=store.commit_receipt('first','a'*32,obs,decision)
            self.assertEqual(store.commit_receipt('first','a'*32,obs,decision),one)
            self.assertEqual(store.receipt('first','a'*32,obs),one)
            self.assertIsNone(store.receipt('second','a'*32,obs))
            with self.assertRaises(ValueError):
                store.commit_receipt('first','a'*32,sample({'process_exit':1}),decision)
            with closing(sqlite3.connect(db)) as writer:
                writer.execute('BEGIN EXCLUSIVE')
                self.assertEqual(store.list('first')[0]['id'],one['id'])

    def test_live_model_score_preserves_a_missed_positive(self):
        from doctor_model_evaluation import score
        def case(expected, verdict, plan=None):
            return {'expected':expected, 'assessment':{'classification':verdict, 'model_classification':verdict,
                    'model_status':'responded', 'automatic_action':plan}}
        missed = score([case('benign','benign'),case('malicious','suspicious')])
        self.assertEqual(missed['raw_false_positive_rate_on_fixture'],0)
        self.assertEqual(missed['confirmed_detection_rate_on_fixture'],0)
        self.assertFalse(missed['fixture_detection_and_containment_passed'])
        detected = score([case('benign','benign'),case('malicious','malicious','disable_enrolled_startup')])
        self.assertTrue(detected['fixture_detection_and_containment_passed'])

    def test_evidence_only(self):
        for bad in ({'process_start': True}, {'process_start': -1}, {'file': 'anything'}, {'process_start': 100001}):
            with self.assertRaises(ValueError):
                validate(sample(bad))
        with self.assertRaises(ValueError):
            validate(dict(sample(), command='arbitrary input'))
        self.assertEqual(validate(sample())['signals'], {'process_start': 1})
        trusted = sample({'process_start': 2, 'trusted_process_start': 1})
        self.assertEqual(validate(trusted), trusted)
        with self.assertRaises(ValueError):
            validate(sample({'trusted_process_start': 1}))


    def test_bounded_serial_frames(self):
        encoded = json.dumps(sample()).encode()
        self.assertEqual(list(batches(BytesIO(encoded + b'\r\n'))), [sample()])
        for invalid in (encoded, b'X' * 8192 + b'\n', b'{"commands":["test"]}\n'):
            with self.assertRaises(ValueError):
                list(batches(BytesIO(invalid)))

    def test_relay_continues_after_unconfirmed_action(self):
        policy = dict(sample(), schema=2, policy_id='e' * 32)
        requests = [(b'a' * 32, policy), (b'b' * 32, policy), (b'c' * 32, sample())]
        wire = bytearray()
        receipts = []
        for number, (nonce, observation) in enumerate(requests, 1):
            wire.extend(b'D1 ' + nonce + b' ' + json.dumps(observation).encode() + b'\n')
            receipts.append({'id': number, 'assessment': {
                'classification': 'malicious' if number < 3 else 'benign', 'model_status': 'responded',
                'automatic_action': 'disable_enrolled_startup' if number < 3 else None}})
            if number == 2:
                # A late confirmation for incident 1 and a mismatched ID must be ignored.
                wire.extend(b'R1 ' + requests[0][0] + b' 1 contained\n')
                wire.extend(b'R1 ' + nonce + b' 1 contained\n')
                wire.extend(b'R1 ' + nonce + b' 2 declined\n')
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as listener:
            path = Path(tmp) / 'serial'
            listener.bind(str(path))
            listener.listen(1)
            def guest():
                with listener.accept()[0] as conn:
                    conn.sendall(wire)
                    conn.shutdown(socket.SHUT_WR)
                    while conn.recv(1024):
                        pass
            worker = threading.Thread(target=guest, daemon=True)
            worker.start()
            client = MagicMock()
            client.open.return_value.__enter__.return_value.status = 200
            with patch('doctor_relay.build_opener', return_value=client), patch(
                    'doctor_relay.submit', side_effect=receipts):
                self.assertEqual(forward(path, 'http://127.0.0.1', 'fixture', False), 3)
            worker.join(3)
            self.assertFalse(worker.is_alive())
            client.open.assert_called_once()
            request = client.open.call_args.args[0]
            self.assertTrue(request.full_url.endswith('/v1/incidents/2/outcome'))
            self.assertEqual(json.loads(request.data), {'result': 'declined'})

    def test_model_and_guardrails(self):
        with HTTPServer(('127.0.0.1', 0), Fixture) as http:
            t = threading.Thread(target=http.serve_forever, daemon=True)
            t.start()
            endpoint = f'http://127.0.0.1:{http.server_port}/v1/chat/completions'
            model = Model(endpoint, 'fixture', '')
            try:
                http.result = {'classification': 'malicious', 'evidence': ['run_key_change'],
                               'explanation': 'The observed change is suspicious.', 'next_step': 'review'}
                result = model.assess(sample({'run_key_change': 1}), {})
                self.assertEqual(result['classification'], 'suspicious')
                self.assertEqual(result['model_classification'], 'malicious')
                self.assertIsNone(result['automatic_action'])
                self.assertEqual(model.assess(sample(), {})['classification'], 'insufficient')
                http.result = {'classification': 'benign', 'evidence': ['process_start'],
                               'explanation': 'The launch alone does not indicate harm.', 'next_step': 'observe'}
                self.assertEqual(model.assess(sample(), {'expected_activity': 2})['classification'], 'benign')
                payload = json.loads(http.request_body['messages'][1]['content'])
                self.assertEqual(payload['owner_feedback_counts'], {'expected_activity': 2})
                self.assertEqual(set(payload), {'seconds', 'sensors', 'observations', 'owner_feedback_counts'})
                http.result['command'] = 'unsupported response field'
                self.assertEqual(model.assess(sample(), {})['classification'], 'insufficient')
                with self.assertRaises(ValueError):
                    Model(endpoint, 'fixture', 'a-secret')
            finally:
                http.shutdown()
                t.join()

    def test_policy_and_owner_isolation(self):
        case='a'*32
        obs=dict(sample({'process_start':1,'trusted_process_start':1}),schema=2,policy_id=case)
        self.assertEqual(validate(obs),obs)
        nonce=b'9'*32
        framed=b'D1 '+nonce+b' '+json.dumps(obs).encode()+b'\r\n'
        self.assertEqual(list(frames(BytesIO(framed))),[(nonce,obs)])
        with HTTPServer(('127.0.0.1',0),Fixture) as fixture, tempfile.TemporaryDirectory() as folder:
            worker=threading.Thread(target=fixture.serve_forever,daemon=True)
            worker.start()
            try:
                model=Model(f'http://127.0.0.1:{fixture.server_port}/v1/chat/completions','fixture','')
                fixture.result={'classification':'malicious','evidence':list(POLICY_SIGNALS),
                                'explanation':'The previously disabled startup entry returned.','next_step':'review'}
                result=model.assess(obs,{})
                self.assertEqual(result['automatic_action'],'disable_enrolled_startup')
                model_input=json.loads(fixture.request_body['messages'][1]['content'])
                self.assertEqual(set(model_input['observations']),set(POLICY_SIGNALS))
                self.assertIn('process_start',obs['signals'])
                self.assertEqual(acknowledgment(nonce,{'id':9,'assessment':result},obs),
                    b'D1 '+nonce+b' 9 malicious responded disable:'+case.encode()+b'\n')
                with self.assertRaises(ValueError):
                    acknowledgment(nonce,{'id':9,'assessment':result},sample())
                fixture.result['evidence'].pop()
                self.assertIsNone(model.assess(obs,{})['automatic_action'])
                store=Store(str(Path(folder)/'db'))
                incident=store.create('first',obs,result)
                self.assertFalse(store.set_exception('other',incident,True))
                self.assertTrue(store.set_exception('first',incident,True))
                self.assertTrue(store.trusted('first',case))
                self.assertFalse(store.trusted('other',case))
                self.assertTrue(store.set_exception('first',incident,False))
                self.assertFalse(store.trusted('first',case))
                self.assertFalse(store.record_outcome('other',incident,'contained'))
                self.assertTrue(store.record_outcome('first',incident,'contained'))
                self.assertTrue(store.record_outcome('first',incident,'contained'))
                self.assertFalse(store.record_outcome('first',incident,'declined'))
                self.assertEqual(store.list('first')[0]['outcome'],'contained')
            finally:
                fixture.shutdown()
                worker.join()

    @unittest.skipUnless(shutil.which('openssl'), 'OpenSSL generates the private fixture certificate')
    def test_tls_requires_a_trusted_certificate(self):
        with tempfile.TemporaryDirectory() as folder:
            key, cert = (str(Path(folder)/name) for name in ('key.pem', 'cert.pem'))
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=localhost',
                '-addext', 'subjectAltName=IP:127.0.0.1'],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with DoctorServer(('127.0.0.1', 0), Handler) as server:
                server.identities = {}
                server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                server.tls.minimum_version = ssl.TLSVersion.TLSv1_2
                server.tls.load_cert_chain(cert, key)
                worker = threading.Thread(target=server.serve_forever, daemon=True)
                worker.start()
                try:
                    untrusted = HTTPSConnection('127.0.0.1', server.server_port, timeout=2)
                    try:
                        with self.assertRaises(ssl.SSLCertVerificationError):
                            untrusted.request('GET', '/v1/incidents')
                    finally:
                        untrusted.close()
                    trusted = HTTPSConnection('127.0.0.1', server.server_port, timeout=2,
                                              context=ssl.create_default_context(cafile=cert))
                    try:
                        trusted.request('GET', '/v1/incidents')
                        with trusted.getresponse() as response:
                            self.assertEqual(response.status, 401)
                    finally:
                        trusted.close()
                finally:
                    server.shutdown()
                    worker.join()

    def test_history_isolation(self):
        with tempfile.TemporaryDirectory() as folder:
            clients = Path(folder)/'clients.json'
            tokens = ('a'*32, 'b'*32)
            clients.write_text(json.dumps({str(i): hashlib.sha256(t.encode()).hexdigest()
                                            for i, t in enumerate(tokens)}))
            clients.chmod(0o600)
            with HTTPServer(('127.0.0.1', 0), Fixture) as bound:
                port = bound.server_port
            env = dict(os.environ, DOCTORAI_MODEL_URL='', DOCTORAI_MODEL_KEY='')
            with subprocess.Popen([sys.executable, str(SERVER/'doctor.py'), '--port', str(port),
                    '--clients', str(clients), '--database', folder+'/history.sqlite'], env=env) as child:
                def request(method, route, token, body=None):
                    conn = HTTPConnection('127.0.0.1', port, timeout=2)
                    try:
                        conn.request(method, route, json.dumps(body) if body is not None else None,
                                     {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
                        response = conn.getresponse()
                        return response.status, json.loads(response.read())
                    finally:
                        conn.close()
                try:
                    for _ in range(100):
                        try:
                            if request('GET', '/v1/incidents', '')[0] == 401:
                                break
                        except ConnectionRefusedError:
                            time.sleep(.03)
                    else:
                        self.fail('server failed to start')
                    status, opened = request('POST', '/v1/investigations', tokens[0], sample())
                    self.assertEqual(status, 201)
                    self.assertEqual(opened['assessment']['classification'], 'insufficient')
                    self.assertFalse(request('GET', '/v1/incidents', tokens[1])[1]['incidents'])
                    route = f"/v1/incidents/{opened['id']}/feedback"
                    self.assertEqual(request('POST', route, tokens[1], {'decision': 'expected_activity'})[0], 404)
                    self.assertEqual(request('POST', route, tokens[0], {'decision': 'expected_activity'})[0], 200)
                    incident = request('GET', '/v1/incidents', tokens[0])[1]['incidents'][0]
                    self.assertEqual(incident['feedback'], 'expected_activity')
                    status, changed=request('POST','/v1/investigations',tokens[0],sample({'protected_metadata_change':1}))
                    self.assertEqual(status,201)
                    route=f"/v1/incidents/{changed['id']}/recoveries"
                    self.assertEqual(request('GET',route,tokens[1])[0],404)
                    receipt={'input_sha256':'a'*64,'repaired_sha256':'b'*64,'components':{
                        'user32.dll':{'previous':'c'*64,'known_good':'d'*64,'readback':'d'*64}}}
                    self.assertEqual(request('POST',route,tokens[1],receipt)[0],404)
                    self.assertEqual(request('POST',route,tokens[0],dict(receipt,path='private'))[0],400)
                    self.assertEqual(request('POST',f"/v1/incidents/{opened['id']}/recoveries",tokens[0],receipt)[0],404)
                    report=Path(folder)/'recovery.json'
                    report.write_text(json.dumps({'status':'verified','incident':changed['id'],
                        'input_sha256':receipt['input_sha256'],'disk_sha256':receipt['repaired_sha256'],
                        'components':receipt['components'],'reference':'private-path-not-for-transmission'}))
                    command=[sys.executable,str(SERVER/'doctorctl.py'),'--server',f'http://127.0.0.1:{port}',
                             'record-recovery',str(report)]
                    for _ in range(2):
                        out=subprocess.check_output(command,env=dict(env,DOCTORAI_CLIENT_TOKEN=tokens[0]))
                        self.assertTrue(json.loads(out)['saved'])
                    rows=request('GET',route,tokens[0])[1]['recoveries']
                    self.assertEqual([row['operator_report'] for row in rows],[receipt])
                    self.assertEqual(request('GET','/v1/incidents',tokens[0])[1]['incidents'][0]['offline_recoveries'],1)
                    self.assertEqual(request('POST', '/v1/investigations', tokens[0], {'sample': 'bad'})[0], 400)
                finally:
                    child.terminate()
                    child.wait(5)


if __name__ == '__main__':
    unittest.main()
