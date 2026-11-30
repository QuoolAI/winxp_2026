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

from doctor import MAX_BODY, NoRedirects, REVIEW, validate_recovery


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--server', default='http://127.0.0.1:8785')
    modes = parser.add_subparsers(dest='mode', required=True)
    submit = modes.add_parser('submit')
    submit.add_argument('observation', type=Path)
    modes.add_parser('review')
    modes.add_parser('exceptions')
    modes.add_parser('recoveries').add_argument('incident',type=int)
    recovery=modes.add_parser('record-recovery')
    recovery.add_argument('report',type=Path,help='private recovery.json from the offline repair')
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
    elif args.mode=='recoveries':
        route+=f'/{args.incident}/recoveries'
    elif args.mode=='record-recovery':
        try:
            with args.report.open('rb') as stream:
                raw=stream.read(32769)
            if len(raw)>32768: raise ValueError('report is too large')
            report=json.loads(raw)
            case=report['incident']
            if type(case) is not int or case<=0 or report['status']!='verified':
                raise ValueError('a verified report with its original incident ID is required')
            components={name:{key:value[key] for key in ('previous','known_good','readback')}
                        for name,value in report['components'].items()}
            data=json.dumps(validate_recovery({'input_sha256':report['input_sha256'],
                'repaired_sha256':report['disk_sha256'],'components':components})).encode()
            route+=f'/{case}/recoveries'
        except (KeyError,TypeError,AttributeError,ValueError,OSError) as error:
            parser.error(str(error))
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
