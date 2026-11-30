#!/usr/bin/env python3
"""Submit a DoctorAI observation, review incidents or record owner feedback."""
import argparse
import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from doctor import MAX_BODY, NoRedirects, REVIEW


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', default='http://127.0.0.1:8785')
    modes = parser.add_subparsers(dest='mode', required=True)
    submit = modes.add_parser('submit')
    submit.add_argument('observation', type=Path)
    modes.add_parser('review')
    modes.add_parser('exceptions')
    for mode in ('trust','untrust'):
        modes.add_parser(mode).add_argument('incident',type=int)
    feedback = modes.add_parser('feedback')
    feedback.add_argument('incident', type=int)
    feedback.add_argument('decision', choices=REVIEW)
    args = parser.parse_args()
    token = os.environ.get('DOCTORAI_CLIENT_TOKEN')
    if not token:
        parser.error('set DOCTORAI_CLIENT_TOKEN in the process environment')
    url = urlsplit(args.server)
    if (not url.hostname or url.path not in ('', '/') or url.query or url.fragment
            or url.username or url.password or url.scheme not in ('http', 'https')
            or (url.scheme == 'http' and url.hostname != '127.0.0.1')):
        parser.error('use HTTPS for a remote server or HTTP on 127.0.0.1')
    route, data = '/v1/incidents', None
    if args.mode == 'submit':
        route = '/v1/investigations'
        with args.observation.open('rb') as file:
            data = file.read(MAX_BODY + 1)
        if not data or len(data) > MAX_BODY:
            parser.error('observation file exceeds the supported limit')
    elif args.mode == 'exceptions':
        route = '/v1/exceptions'
    elif args.mode in ('trust','untrust'):
        route += f'/{args.incident}/exception'
        data = json.dumps({'trusted':args.mode=='trust'}).encode()
    elif args.mode == 'feedback':
        route += f'/{args.incident}/feedback'
        data = json.dumps({'decision': args.decision}).encode()
    headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
    client = build_opener(ProxyHandler({}), NoRedirects())
    try:
        with client.open(Request(args.server.rstrip('/') + route, data, headers), timeout=38) as reply:
            response = json.loads(reply.read(4 * 1024 * 1024))
    except HTTPError as error:
        print(f'DoctorAI returned HTTP {error.code}', file=sys.stderr)
        return 1
    print(json.dumps(response, indent=2, ensure_ascii=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
