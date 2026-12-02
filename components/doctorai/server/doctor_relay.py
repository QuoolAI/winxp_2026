#!/usr/bin/env python3
"""Relay a private QEMU serial socket's DoctorAI observations to one owner."""
import argparse
import json
import os
import re
import socket
import sys
import time
from urllib.error import HTTPError, URLError
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from doctor import MAX_BODY, NoRedirects, validate


def serial_lines(reader):
    while True:
        line = reader.readline(MAX_BODY + 1)
        if not line:
            return
        if len(line) > MAX_BODY or not line.endswith(b'\n'):
            raise ValueError('invalid serial frame length')
        yield line


def observation(line):
    nonce = None
    if line.startswith(b'D1 '):
        prefix = re.fullmatch(rb'D1 ([0-9a-f]{32}) (.+)\r?\n', line)
        if not prefix:
            raise ValueError('invalid tagged observation')
        nonce, line = prefix[1], prefix[2]
    return nonce, validate(json.loads(line))


def frames(reader):
    for line in serial_lines(reader):
        yield observation(line)


def batches(reader):
    for _, sample in frames(reader):
        yield sample


def acknowledgment(nonce, receipt, sample):
    case = receipt.get('id')
    assessment = receipt.get('assessment')
    if type(case) is not int or not 0 < case < 2**63 or not isinstance(assessment, dict):
        raise ValueError('invalid incident receipt')
    verdict, model = assessment.get('classification'), assessment.get('model_status')
    if verdict not in ('benign', 'suspicious', 'malicious', 'insufficient') or model not in ('responded', 'unavailable'):
        raise ValueError('invalid analyst status')
    action = assessment.get('automatic_action')
    suffix = ''
    if action is not None:
        if (sample['schema'] != 2 or verdict != 'malicious' or model != 'responded' or
                action != 'disable_enrolled_startup'):
            raise ValueError('inconsistent containment plan')
        suffix = ' disable:' + sample['policy_id']
    return b'D1 ' + nonce + f' {case} {verdict} {model}{suffix}\n'.encode('ascii')


def submit(client,request,retry):
    deadline=time.monotonic()+40
    while True:
        try:
            with client.open(request,timeout=max(1,deadline-time.monotonic())) as response:
                if response.status!=201: raise ValueError('server did not record incident')
                return json.loads(response.read(32768))
        except HTTPError as error:
            if error.code!=503 or not retry: raise
        except (URLError,ConnectionError,TimeoutError):
            if not retry: raise
        if time.monotonic()+1>=deadline: raise TimeoutError('analyst receipt deadline')
        time.sleep(.4)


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
            pending_action = None
            for line in serial_lines(reader):
                if line.startswith(b'R1 '):
                    match = re.fullmatch(rb'R1 ([0-9a-f]{32}) ([1-9][0-9]{0,18}) (contained|declined)\n', line)
                    if not match or pending_action != (match[1], int(match[2])):
                        continue
                    url = server.rstrip('/') + f"/v1/incidents/{pending_action[1]}/outcome"
                    body = json.dumps({'result': match[3].decode('ascii')}).encode()
                    with client.open(Request(url, body, headers), timeout=10) as saved:
                        if saved.status != 200:
                            raise ValueError('analyst did not record local outcome')
                    pending_action = None
                    if once:
                        break
                    continue

                # One serial worker sends its outcome before its next observation.
                # A missing confirmation leaves the previous incident unresolved.
                if once and submitted:
                    break
                nonce, sample = observation(line)
                pending_action = None
                body = json.dumps(sample).encode()
                request = Request(server.rstrip('/')+'/v1/investigations', data=body, headers=headers)
                if nonce is not None: request.add_header('Idempotency-Key',nonce.decode('ascii'))
                receipt=submit(client,request,nonce is not None)
                if type(receipt.get('id')) is not int:
                    raise ValueError('invalid incident receipt')
                if nonce is not None:
                    connection.sendall(acknowledgment(nonce, receipt, sample))
                    if receipt['assessment'].get('automatic_action'):
                        pending_action = (nonce, receipt['id'])
                        if once:
                            connection.settimeout(65)
                submitted += 1
                print(json.dumps({'doctorai_incident_id': receipt['id']}), flush=True)
                if once and pending_action is None:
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
