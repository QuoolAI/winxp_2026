"""Deterministic local verdict fixture for the native rollback regression."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'components/doctorai/server'))
from doctor import POLICY_SIGNALS


class Model(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path!='/v1/chat/completions':
            self.send_error(404)
            return
        length=int(self.headers.get('Content-Length',0))
        if not 1<=length<=32768:
            self.send_error(400)
            return
        payload=json.loads(self.rfile.read(length))
        observed=json.loads(payload['messages'][1]['content'])['observations']
        active=set(POLICY_SIGNALS).issubset(observed)
        result={'classification':'malicious' if active else 'benign',
                'evidence':sorted(POLICY_SIGNALS) if active else list(observed)[:1],
                'explanation':'Controlled simulation of a confirmed enrolled policy violation.' if active
                              else 'The observations are compatible with normal activity.',
                'next_step':'review' if active else 'observe'}
        raw=json.dumps({'choices':[{'message':{'content':json.dumps(result)}}]}).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port',type=int,required=True)
    with HTTPServer(('127.0.0.1',parser.parse_args().port),Model) as server:
        server.serve_forever()
