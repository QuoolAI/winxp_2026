"""Expose one loopback chat model to the isolated XP regression via test TLS."""
import argparse
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl


class Chat(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        if self.path != '/v1/chat/completions' or not 1 <= length <= 8192 or self.headers.get('Authorization'):
            self.send_error(400)
            return
        body = self.rfile.read(length)
        request = json.loads(body)
        if request.get('model') != 'xp25-local' or 'Screen resolution' not in request['messages'][1]['content']:
            self.send_error(400)
            return
        conn = HTTPConnection('127.0.0.1', self.server.model_port, timeout=35)
        try:
            conn.request('POST', self.path, body, {'Content-Type': 'application/json'})
            reply = conn.getresponse()
            raw = reply.read(32769)
            if len(raw) > 32768:
                self.send_error(502)
                return
            self.send_response(reply.status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            if reply.status == 200:
                self.server.article.write_text(json.loads(raw)['choices'][0]['message']['content'])
        finally:
            conn.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ('cert', 'key', 'article'):
        p.add_argument('--'+flag, type=Path, required=True)
    for flag in ('port', 'model-port'):
        p.add_argument('--'+flag, type=int, required=True)
    a = p.parse_args()
    with HTTPServer(('127.0.0.1',a.port),Chat) as server:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(a.cert,a.key)
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
        server.model_port=a.model_port
        server.article=a.article
        server.serve_forever()
