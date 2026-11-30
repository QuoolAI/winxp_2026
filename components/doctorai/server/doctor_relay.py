#!/usr/bin/env python3
"""Relay a private QEMU serial socket's DoctorAI observations to one owner."""
import argparse
import json
import os
import socket
import sys
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from doctor import MAX_BODY, NoRedirects, validate


def batches(reader):
    while True:
        line = reader.readline(MAX_BODY + 1)
        if not line:
            return
        if len(line) > MAX_BODY or not line.endswith(b'\n'):
            raise ValueError('invalid serial frame length')
        yield validate(json.loads(line))


def forward(path, server, token, once):
    parts = urlsplit(server)
    if (not parts.hostname or parts.username or parts.password or parts.fragment or parts.query
            or parts.path not in ('', '/') or parts.scheme not in ('http', 'https')
            or (parts.scheme == 'http' and parts.hostname != '127.0.0.1')):
        raise ValueError('use HTTPS or loopback HTTP')
    if not token or not path.is_socket() or path.stat().st_uid != os.getuid():
        raise ValueError('a client token and an owned Unix socket are required')
    if path.parent.stat().st_mode & 0o077:
        raise ValueError('the serial socket must be under a private directory')
    client = build_opener(ProxyHandler({}), NoRedirects())
    submitted = 0
    headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.connect(str(path))
        with connection.makefile('rb') as reader:
            for sample in batches(reader):
                body = json.dumps(sample).encode()
                request = Request(server.rstrip('/')+'/v1/investigations', data=body, headers=headers)
                with client.open(request, timeout=15) as response:
                    if response.status != 201:
                        raise RuntimeError('server did not record incident')
                    receipt = json.loads(response.read(32768))
                if type(receipt.get('id')) is not int:
                    raise ValueError('invalid incident receipt')
                submitted += 1
                print(json.dumps({'doctorai_incident_id': receipt['id']}), flush=True)
                if once:
                    break
    return submitted


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--socket', type=Path, required=True)
    p.add_argument('--server', default='http://127.0.0.1:8785')
    p.add_argument('--once', action='store_true')
    args = p.parse_args()
    sys.exit(0 if forward(args.socket.resolve(), args.server,
                          os.environ.get('DOCTORAI_CLIENT_TOKEN'), args.once) else 1)
