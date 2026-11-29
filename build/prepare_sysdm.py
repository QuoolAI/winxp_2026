#!/usr/bin/env python3
"""Remove the registration block from the en-US XP System Properties dialog."""
import argparse
import hashlib
import json
from pathlib import Path

from pe_resources import Resources, dialog, dialog_data
from prepare_branding import MACHINE_LINES

ROOT = Path(__file__).resolve().parents[1]
GENERAL = (5, 101, 1033)
REGISTRATION = {12, 56, 57, 58, 59}
COMPUTER = {61, 69, *MACHINE_LINES}


def remove_registration(page):
    items = {item['id']: item for item in page['items']}
    heading = items.get(12, {})
    computer = items.get(61, {})
    if (page['title'] != 'General'
            or not (REGISTRATION | COMPUTER) <= items.keys()
            or heading.get('text') != 'Registered to:' or heading['y'] != 71
            or computer.get('text') != 'Computer:' or computer['y'] != 126
            or any(items[k]['cls'] != 'Link Window' for k in MACHINE_LINES)):
        raise ValueError('unrecognized System Properties General layout')
    page['items'] = [item for item in page['items'] if item['id'] not in REGISTRATION]
    space = computer['y'] - heading['y']
    for ident in COMPUTER:
        items[ident]['y'] -= space


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source, out = args.input.resolve(), args.output.resolve()
    if any(not p.is_relative_to(ROOT / '.work') for p in (source, out)) or out.exists():
        parser.error('use a private input and fresh output directory under .work/')
    resources = Resources(source)
    page = dialog(resources.entries[GENERAL]['data'])
    remove_registration(page)
    resources.entries[GENERAL]['data'] = dialog_data(page)
    out.mkdir(parents=True)
    result = resources.write(out / 'sysdm.cpl')
    record = {'input_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
              'changed_resources': [list(GENERAL)], 'removed_controls': sorted(REGISTRATION),
              **result}
    (out / 'manifest.json').write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record))


if __name__ == '__main__':
    main()
