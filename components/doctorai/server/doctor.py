#!/usr/bin/env python3
"""DoctorAI's advisory analysis service. It accepts observation metadata only."""
import argparse
import hashlib
import hmac
import json
import os
import re
import sqlite3
import ssl
import threading
from socketserver import ThreadingMixIn
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

MAX_BODY = 8192
MAX_REPLY = 32768
SIGNALS = {
    'trusted_process_start': 'Some new processes under this Windows account matched local program identities the user explicitly trusts. This is contextual feedback only. The count does not attribute other activity to these processes or establish their safety.',
    'process_write_thread_rights': 'Security auditing recorded a request for a process handle with both write-memory and create-thread rights. The rights do not establish use, injection or harmful intent.',
    'denied_privileged_operation': 'Security auditing recorded a failed privileged service or object operation. The denial is not evidence of successful elevation.',
    'tcp_established': 'A newly observed established IPv4 TCP socket. Endpoint identities are withheld.',
    'driver_appeared': 'A loaded driver appeared between two system snapshots.',
    'module_appeared': 'A sampled process acquired a module between observations of the same process lifetime.',
    'working_set_growth': 'A sampled process working set grew by at least 16 MiB. This can be normal.',
    'process_start': 'A process appeared in a Toolhelp snapshot.',
    'process_exit': 'A process disappeared from a Toolhelp snapshot.',
    'run_key_change': 'The current user Run key changed. Writer and reason are unknown.',
    'protected_metadata_change': 'Size or modification time changed for one of the monitored system files.',
    'audit_log_gap': 'Security audit record continuity was lost.',
    'audit_log_cleared': 'The Security log recorded a clearing event.',
    'audit_policy_changed': 'The Security log recorded an audit policy change.',
    'audit_service_install_attempt': 'The Security log recorded a service installation attempt.',
    'audit_privileged_operation': 'The Security log recorded an audited privileged operation.',
    'audit_user_right_assigned': 'The Security log recorded assignment of a user right.',
}
POLICY_SIGNALS = {
    'owner_disabled_entry': 'The owner explicitly disabled this particular current-user startup value.',
    'same_payload_returned': 'The disabled name, type and exact data subsequently reappeared.',
    'confirmed_present': 'A second local observation still matched the saved entry.',
}
SENSORS = ('process', 'run_key', 'protected_files', 'security_log')
VERDICTS = ('benign', 'suspicious', 'malicious', 'insufficient')
REVIEW = ('expected_activity', 'unexpected_activity', 'uncertain')
RECOVERABLE = {'ntdll.dll', 'user32.dll', 'win32k.sys', 'winlogon.exe', 'DoctorAI.exe'}
PROMPT = (
    'You are a defensive analyst reviewing observed Windows XP behavior. '
    'Common administrative, modding, debugging, key generation and unsigned software are not '
    'malicious categories. Never invent evidence or propose commands. '
    'Return JSON with exactly classification, evidence, explanation and next_step fields. '
    'classification is benign, suspicious, malicious or insufficient. '
    'evidence is a list of observed positive signal identifiers from this sample. '
    'explanation is plain text up to 1200 characters. '
    'next_step is observe, ask_owner or review. Use insufficient if collection is incomplete '
    'and offers no basis for a meaningful conclusion.'
)


def validate(sample):
    if not isinstance(sample,dict) or type(sample.get('schema')) is not int or sample['schema'] not in (1,2):
        raise ValueError('unsupported schema')
    fields = {'schema', 'seconds', 'sensors', 'signals'}
    if sample['schema'] == 2:
        fields.add('policy_id')
        if not isinstance(sample.get('policy_id'),str) or not re.fullmatch(r'[0-9a-f]{32}',sample['policy_id']):
            raise ValueError('invalid local policy identifier')
    if set(sample) != fields:
        raise ValueError('invalid observation envelope')
    if type(sample['seconds']) is not int or not 1 <= sample['seconds'] <= 3600:
        raise ValueError('invalid observation interval')
    sensors, signals = sample['sensors'], sample['signals']
    if (not isinstance(sensors, dict) or set(sensors) not in (set(SENSORS), set(SENSORS)|{'tcp','drivers','modules','memory'})
            or any(value not in ('available', 'unavailable', 'partial') for value in sensors.values())):
        raise ValueError('invalid sensor status')
    if (not isinstance(signals, dict) or set(signals) - SIGNALS.keys()
            or any(type(n) is not int or not 0 <= n <= 100000 for n in signals.values())):
        raise ValueError('invalid signal metadata')
    if signals.get('trusted_process_start', 0) > signals.get('process_start', 0):
        raise ValueError('trusted launches exceed observed launches')
    return sample


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Model:
    def __init__(self, url, name, key):
        if url:
            parts = urlsplit(url)
            if (not parts.hostname or parts.username or parts.password or parts.fragment or parts.query
                    or parts.scheme not in ('http', 'https')
                    or (parts.scheme == 'http' and (key or parts.hostname not in ('127.0.0.1', '::1', 'localhost')))):
                raise ValueError('use HTTPS, or anonymous loopback HTTP for a local model')
            if not parts.path.endswith('/chat/completions') or not name:
                raise ValueError('a Chat Completions URL and model are required')
        self.url, self.name, self.key = url, name, key
        self.opener = build_opener(ProxyHandler({}), NoRedirects())

    def assess(self, observation, feedback):
        if not self.url:
            return unavailable('No model is configured.')
        policy = observation.get('policy_id')
        if policy:
            # The stored sample also contains whole-machine counters. They have no
            # causal link to this entry and must not be cited to justify changing it.
            evidence = {k: {'count': 1, 'meaning': v} for k,v in POLICY_SIGNALS.items()}
        else:
            evidence = {key: {'count': count, 'meaning': SIGNALS[key]}
                        for key, count in observation['signals'].items() if count}
        if not evidence:
            return unavailable('The sample contains no positive observations.')
        fields = {
            'classification': {'type': 'string', 'enum': list(VERDICTS)},
            'evidence': {'type': 'array', 'items': {'type': 'string', 'enum': sorted(evidence)}},
            'explanation': {'type': 'string'},
            'next_step': {'type': 'string', 'enum': ['observe', 'ask_owner', 'review']},
        }
        payload = {
            'model': self.name,
            'max_tokens': 480,
            'messages': [
                {'role': 'system', 'content': PROMPT + (
                    ' Assess the change to the owner’s startup configuration. In chronological order, '
                    'the owner explicitly disabled one entry, the same executable registration returned, '
                    'and an independent later read verified that it was enabled again. The recorded '
                    'owner policy still calls for that exact registration to remain disabled. Consider '
                    'the consequence for the next logon. The writer and the executable’s intent are '
                    'unknown. Limit your verdict to the observed configuration change.'
                    if policy else ' These are whole-machine counters. Events may be unrelated. '
                    'They carry no actor or authorization attribution.')},
                {'role': 'user', 'content': json.dumps({
                    'seconds': observation['seconds'], 'sensors': observation['sensors'],
                    'observations': evidence, 'owner_feedback_counts': feedback
                }, sort_keys=True)},
            ],
            'response_format': {'type': 'json_schema', 'json_schema': {
                'name': 'doctor_assessment', 'strict': True, 'schema': {
                    'type': 'object', 'properties': fields, 'required': list(fields),
                    'additionalProperties': False}}},
        }
        headers = {'Content-Type': 'application/json'}
        if self.key:
            headers['Authorization'] = 'Bearer ' + self.key
        try:
            def complete():
                req = Request(self.url, json.dumps(payload).encode(), headers)
                with self.opener.open(req, timeout=30) as response:
                    return response.read(MAX_REPLY + 1)
            try:
                raw = complete()
            except HTTPError as error:
                if error.code not in (400, 422):
                    raise
                del payload['response_format']
                raw = complete()
            if len(raw) > MAX_REPLY:
                raise ValueError('response limit')
            result = json.loads(json.loads(raw)['choices'][0]['message']['content'])
            if set(result) != {'classification', 'evidence', 'explanation', 'next_step'}:
                raise ValueError('unexpected response fields')
            verdict, cited, explanation, step = (result[k] for k in
                ('classification', 'evidence', 'explanation', 'next_step'))
            if (verdict not in VERDICTS or step not in ('observe', 'ask_owner', 'review')
                    or not isinstance(cited, list) or len(cited) != len(set(cited))
                    or any(key not in evidence for key in cited) or (verdict != 'insufficient' and not cited)
                    or not isinstance(explanation, str) or not 1 <= len(explanation) <= 1200):
                raise ValueError('invalid assessment')
        except (URLError, TimeoutError, OSError, ValueError, TypeError, KeyError, IndexError, RecursionError):
            return unavailable('The model did not return a valid assessment.')
        corroborated = bool(policy and verdict == 'malicious' and set(POLICY_SIGNALS).issubset(cited))
        return {'classification': 'suspicious' if verdict == 'malicious' and not corroborated else verdict,
                'model_classification': verdict, 'evidence': cited, 'explanation': explanation,
                'next_step': 'review' if verdict == 'malicious' else step,
                'model_status': 'responded',
                'automatic_action': 'disable_enrolled_startup' if corroborated else None}


def unavailable(reason):
    return {'classification': 'insufficient', 'evidence': [], 'explanation': reason,
            'next_step': 'observe', 'model_status': 'unavailable', 'automatic_action': None}


def validate_recovery(receipt):
    def digest(value):
        return isinstance(value,str) and re.fullmatch(r'[a-f0-9]{64}',value)
    if not isinstance(receipt,dict) or set(receipt)!={'input_sha256','repaired_sha256','components'}:
        raise ValueError('unexpected recovery fields')
    if not all(digest(receipt[key]) for key in ('input_sha256','repaired_sha256')):
        raise ValueError('invalid disk digest')
    components=receipt['components']
    if not isinstance(components,dict) or not components or set(components)-RECOVERABLE:
        raise ValueError('unexpected protected component')
    for values in components.values():
        if (not isinstance(values,dict) or set(values)!={'previous','known_good','readback'} or
                not all(digest(v) for v in values.values()) or values['known_good']!=values['readback']):
            raise ValueError('unverified component readback')
    return receipt


class Store:
    def __init__(self, database):
        self.database = database
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS incident (
                id INTEGER PRIMARY KEY, owner TEXT NOT NULL,
                observed TEXT NOT NULL, assessment TEXT NOT NULL,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, feedback TEXT
            )""")
            db.execute('CREATE TABLE IF NOT EXISTS request(owner TEXT NOT NULL, nonce TEXT NOT NULL, '
                       'incident INTEGER NOT NULL, PRIMARY KEY(owner,nonce))')
            db.execute('CREATE INDEX IF NOT EXISTS incident_owner_id ON incident(owner,id)')
            db.execute("""CREATE TABLE IF NOT EXISTS exception(
                owner TEXT NOT NULL, policy TEXT NOT NULL, incident INTEGER NOT NULL,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(owner,policy))""")
            db.execute("""CREATE TABLE IF NOT EXISTS outcome(
                owner TEXT NOT NULL, incident INTEGER NOT NULL, result TEXT NOT NULL,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(owner,incident))""")
            db.execute("""CREATE TABLE IF NOT EXISTS recovery(
                owner TEXT NOT NULL, incident INTEGER NOT NULL, disk TEXT NOT NULL, report TEXT NOT NULL,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(owner,incident,disk))""")

    def create(self, owner, observation, assessment):
        with closing(sqlite3.connect(self.database)) as db, db:
            return db.execute(
                'INSERT INTO incident(owner,observed,assessment) VALUES (?,?,?)',
                (owner, json.dumps(observation), json.dumps(assessment))).lastrowid

    def receipt(self,owner,nonce,sample):
        if nonce is None: return None
        with closing(sqlite3.connect(self.database)) as db:
            row=db.execute('SELECT i.id,i.observed,i.assessment FROM request r JOIN incident i ON i.id=r.incident '
                           'AND i.owner=r.owner WHERE r.owner=? AND r.nonce=?',(owner,nonce)).fetchone()
            if not row: return None
            if json.loads(row[1])!=sample: raise ValueError('conflicting observation for this request')
            return {'id':row[0],'assessment':json.loads(row[2])}

    def commit_receipt(self,owner,nonce,sample,assessment):
        with closing(sqlite3.connect(self.database,timeout=12)) as db,db:
            db.execute('BEGIN IMMEDIATE')
            if nonce:
                row=db.execute('SELECT i.id,i.observed,i.assessment FROM request r JOIN incident i ON i.id=r.incident '
                               'AND i.owner=r.owner WHERE r.owner=? AND r.nonce=?',(owner,nonce)).fetchone()
                if row:
                    if json.loads(row[1])!=sample: raise ValueError('conflicting observation for this request')
                    return {'id':row[0],'assessment':json.loads(row[2])}
            if assessment['automatic_action'] and db.execute('SELECT 1 FROM exception WHERE owner=? AND policy=?',
                    (owner,sample.get('policy_id'))).fetchone():
                assessment=dict(assessment,automatic_action=None,next_step='ask_owner')
            incident=db.execute('INSERT INTO incident(owner,observed,assessment) VALUES(?,?,?)',
                (owner,json.dumps(sample),json.dumps(assessment))).lastrowid
            if nonce: db.execute('INSERT INTO request VALUES(?,?,?)',(owner,nonce,incident))
            return {'id':incident,'assessment':assessment}

    def list(self, owner):
        with closing(sqlite3.connect(self.database)) as db:
            return [{'id': row[0], 'created_utc': row[1], 'observation': json.loads(row[2]),
                     'assessment': json.loads(row[3]), 'feedback': row[4], 'outcome': row[5],
                     'offline_recoveries':row[6]}
                    for row in db.execute(
                        'SELECT i.id,i.created,i.observed,i.assessment,i.feedback,o.result,'
                        '(SELECT count(*) FROM recovery r WHERE r.owner=i.owner AND r.incident=i.id) FROM incident i '
                        'LEFT JOIN outcome o ON o.incident=i.id AND o.owner=i.owner '
                        'WHERE i.owner=? ORDER BY i.id DESC LIMIT 100', (owner,))]

    def feedback(self, owner, incident, decision):
        with closing(sqlite3.connect(self.database)) as db, db:
            return db.execute('UPDATE incident SET feedback=? WHERE owner=? AND id=?',
                              (decision, owner, incident)).rowcount == 1

    def record_outcome(self, owner, incident, result):
        with closing(sqlite3.connect(self.database)) as db, db:
            row = db.execute('SELECT assessment FROM incident WHERE owner=? AND id=?',(owner,incident)).fetchone()
            if not row or json.loads(row[0]).get('automatic_action') != 'disable_enrolled_startup':
                return False
            db.execute('INSERT OR IGNORE INTO outcome(owner,incident,result) VALUES(?,?,?)',(owner,incident,result))
            return db.execute('SELECT result FROM outcome WHERE owner=? AND incident=?',
                              (owner,incident)).fetchone()[0] == result

    def feedback_counts(self, owner):
        with closing(sqlite3.connect(self.database)) as db:
            return dict(db.execute(
                'SELECT feedback, count(*) FROM (SELECT feedback FROM incident WHERE owner=? '
                'AND feedback IS NOT NULL ORDER BY id DESC LIMIT 100) GROUP BY feedback', (owner,)))

    def record_recovery(self, owner, incident, receipt):
        validate_recovery(receipt)
        disk=receipt['repaired_sha256']
        report=json.dumps(receipt,sort_keys=True)
        with closing(sqlite3.connect(self.database)) as db, db:
            row=db.execute('SELECT observed FROM incident WHERE owner=? AND id=?',(owner,incident)).fetchone()
            if not row or not json.loads(row[0])['signals'].get('protected_metadata_change'):
                return False
            db.execute('INSERT OR IGNORE INTO recovery(owner,incident,disk,report) VALUES(?,?,?,?)',
                       (owner,incident,disk,report))
            return db.execute('SELECT report FROM recovery WHERE owner=? AND incident=? AND disk=?',
                              (owner,incident,disk)).fetchone()[0]==report

    def recoveries(self,owner,incident):
        with closing(sqlite3.connect(self.database)) as db:
            if not db.execute('SELECT 1 FROM incident WHERE owner=? AND id=?',(owner,incident)).fetchone():
                return None
            return [{'recorded_utc':stamp,'operator_report':json.loads(report)} for stamp,report in db.execute(
                'SELECT created,report FROM recovery WHERE owner=? AND incident=? ORDER BY rowid DESC LIMIT 100',
                (owner,incident))]

    def exceptions(self, owner):
        with closing(sqlite3.connect(self.database)) as db:
            return [{'policy_id':row[0],'incident':row[1],'created_utc':row[2]} for row in
                    db.execute('SELECT policy,incident,created FROM exception WHERE owner=? ORDER BY created DESC',(owner,))]

    def trusted(self, owner, policy):
        with closing(sqlite3.connect(self.database)) as db:
            return bool(db.execute('SELECT 1 FROM exception WHERE owner=? AND policy=?',(owner,policy)).fetchone())

    def set_exception(self, owner, incident, trusted):
        with closing(sqlite3.connect(self.database)) as db, db:
            row = db.execute('SELECT observed FROM incident WHERE owner=? AND id=?',(owner,incident)).fetchone()
            policy = json.loads(row[0]).get('policy_id') if row else None
            if not policy:
                return False
            if trusted:
                db.execute('INSERT OR REPLACE INTO exception(owner,policy,incident) VALUES(?,?,?)',(owner,policy,incident))
            else:
                db.execute('DELETE FROM exception WHERE owner=? AND policy=?',(owner,policy))
            return True


class DoctorServer(ThreadingMixIn, HTTPServer):
    tls = None
    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self.capacity = threading.BoundedSemaphore(12)
        super().__init__(*args, **kwargs)

    def process_request(self, connection, address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(connection)
            return
        try:
            super().process_request(connection,address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, connection, address):
        try:
            connection.settimeout(12)
            if self.tls:
                try:
                    connection = self.tls.wrap_socket(connection,server_side=True)
                except OSError:
                    connection.close()
                    return
            super().process_request_thread(connection,address)
        finally:
            self.capacity.release()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(12)
        super().setup()

    def handle_one_request(self):
        try:
            return super().handle_one_request()
        except sqlite3.OperationalError as error:
            if 'locked' not in str(error) and 'busy' not in str(error): raise
            self.close_connection=True
            self.emit(503,{'error':'incident storage is busy'})

    def log_message(self, *_):
        pass

    def emit(self, status, payload):
        raw = json.dumps(payload, ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(raw)

    def owner(self):
        values = self.headers.get_all('Authorization', [])
        auth = values[0] if len(values) == 1 else ''
        if not auth.startswith('Bearer ') or len(auth) > 256:
            return None
        digest = hashlib.sha256(auth[7:].encode()).hexdigest()
        for owner, expected in self.server.identities.items():
            if hmac.compare_digest(digest, expected):
                return owner
        return None

    def do_GET(self):
        owner = self.owner()
        recovery=re.fullmatch(r'/v1/incidents/([1-9][0-9]{0,17})/recoveries',self.path)
        if not owner:
            self.emit(401, {'error': 'authorization required'})
        elif self.path == '/v1/exceptions':
            self.emit(200, {'exceptions': self.server.store.exceptions(owner)})
        elif self.path == '/v1/incidents':
            self.emit(200, {'incidents': self.server.store.list(owner)})
        elif recovery:
            rows=self.server.store.recoveries(owner,int(recovery[1]))
            if rows is None:
                self.emit(404,{'error':'unknown incident'})
            else:
                self.emit(200,{'recoveries':rows})
        else:
            self.emit(404, {'error': 'unknown route'})

    def do_POST(self):
        owner = self.owner()
        if not owner:
            self.emit(401, {'error': 'authorization required'})
            return
        feedback = re.fullmatch(r'/v1/incidents/([1-9][0-9]{0,17})/(feedback|exception|outcome|recoveries)', self.path)
        if not feedback and self.path != '/v1/investigations':
            self.emit(404, {'error': 'unknown route'})
            return
        try:
            if self.headers.get_content_type() != 'application/json' or self.headers.get('Transfer-Encoding'):
                raise ValueError('expected a fixed-size JSON body')
            length = int(self.headers.get('Content-Length', '0'))
            if len(self.headers.get_all('Content-Length', [])) != 1 or not 1 <= length <= MAX_BODY:
                raise ValueError('body limit')
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError('truncated body')
            data = json.loads(raw)
            if feedback and feedback[2]=='recoveries':
                ok=self.server.store.record_recovery(owner,int(feedback[1]),data)
                self.emit(200 if ok else 404,{'saved':ok})
            elif feedback and feedback[2] == 'exception':
                if not isinstance(data,dict) or set(data) != {'trusted'} or type(data['trusted']) is not bool:
                    raise ValueError('invalid exception')
                ok = self.server.store.set_exception(owner,int(feedback[1]),data['trusted'])
                self.emit(200 if ok else 404, {'saved':ok})
            elif feedback and feedback[2] == 'outcome':
                if not isinstance(data,dict) or set(data) != {'result'} or data['result'] not in ('contained','declined'):
                    raise ValueError('invalid outcome')
                ok = self.server.store.record_outcome(owner,int(feedback[1]),data['result'])
                self.emit(200 if ok else 404, {'saved':ok})
            elif feedback:
                if not isinstance(data, dict) or set(data) != {'decision'} or data['decision'] not in REVIEW:
                    raise ValueError('invalid feedback')
                ok = self.server.store.feedback(owner, int(feedback[1]), data['decision'])
                self.emit(200 if ok else 404, {'saved': ok})
            else:
                sample = validate(data)
                feedback_counts = self.server.store.feedback_counts(owner)
                nonce=self.headers.get('Idempotency-Key')
                if nonce is not None and not re.fullmatch('[0-9a-f]{32}',nonce): raise ValueError('invalid request key')
                saved=self.server.store.receipt(owner,nonce,sample)
                if saved:
                    self.emit(201,saved)
                    return
                policy = sample.get('policy_id')
                if policy:
                    feedback_counts['owner_trusts_this_entry'] = self.server.store.trusted(owner,policy)
                assessment = self.server.model.assess(sample, feedback_counts)
                self.emit(201,self.server.store.commit_receipt(owner,nonce,sample,assessment))
        except (ValueError, TimeoutError, RecursionError):
            self.emit(400, {'error': 'invalid request'})


def load_identities(path):
    if path.stat().st_mode & 0o077:
        raise ValueError('client identity file must be private to the server account')
    data = json.loads(path.read_text())
    if (not isinstance(data, dict) or not 1 <= len(data) <= 100 or
            any(not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name) or
                not isinstance(key, str) or not re.fullmatch(r'[a-f0-9]{64}', key)
                for name, key in data.items()) or len(set(data.values())) != len(data)):
        raise ValueError('expected distinct SHA-256 bearer digests keyed by owner')
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--listen', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8785)
    parser.add_argument('--database', required=True)
    parser.add_argument('--clients', type=Path, required=True)
    parser.add_argument('--cert')
    parser.add_argument('--key')
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key) or (args.listen != '127.0.0.1' and not args.cert):
        parser.error('network listeners require a TLS certificate and private key')
    os.umask(0o077)
    identities = load_identities(args.clients)
    model = Model(os.environ.get('DOCTORAI_MODEL_URL', ''),
                  os.environ.get('DOCTORAI_MODEL', 'gpt-4.1-mini'),
                  os.environ.get('DOCTORAI_MODEL_KEY', ''))
    with DoctorServer((args.listen, args.port), Handler) as server:
        server.identities, server.model, server.store = identities, model, Store(args.database)
        if args.cert:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(args.cert, args.key)
            server.tls = tls
        server.serve_forever()


if __name__ == '__main__':
    main()
