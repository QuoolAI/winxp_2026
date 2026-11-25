#!/usr/bin/env python3
"""Package an XP25 Aero engineering image: the current XP25 system with XP25 Aero installed.

  * BASELINE (image-04, checked by SHA-256) is copied by reflink and frozen;
  * UPDATE (a MerlinAI update staged by the deployment agent, e.g. the FltMgr kernel) is applied
    with the agent's rules, so the image is the system XP25-Winlogon-Fix runs;
  * offline, two existing files are replaced (their security descriptors stay):
      - uxtheme.dll in system32 and dllcache: only the visual-style public key (and the PE
        checksum) changes to XP25's (build/vstyle_sign.py patch-uxtheme), and only if both
        copies are the expected SP3 file;
      - luna.msstyles: Microsoft's signature is verified, then replaced by an XP25 signature;
        everything before the signature stays byte-identical;
  * one boot with the install CD (components/aero/install/aero-setup.cmd, the signed style,
    its .theme and wallpaper, the aero probe): XP25 is logged on, the installer copies the
    new files in the guest (so they get normal access control), checks both signatures and
    the Display Properties enumeration, and the guest is turned off from the Start menu;
  * the disk is frozen and checked offline.

  package_aero_image.py --output DIR --baseline IMG --baseline-sha256 HEX --update STAGE
      --style SIGNED.msstyles --private KEY.pem --probe aero_probe.exe

The originals of the replaced files are kept in DIR/originals/ for an offline rollback."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'build'))
sys.path.insert(0, str(ROOT / 'components/aero'))
import vstyle_sign                         # noqa: E402
import generate                            # noqa: E402

spec = importlib.util.spec_from_file_location('newbie_template', ROOT / 'remote-access/newbie_template.py')
nt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nt)
lab = nt.lab

UXTHEME = ('/WINDOWS/system32/uxtheme.dll', '/WINDOWS/system32/dllcache/uxtheme.dll')
SP3_UXTHEME_SHA256 = None                  # recorded from the baseline; both copies must agree
LUNA = '/WINDOWS/Resources/Themes/Luna/luna.msstyles'
STARTUP = '/Documents and Settings/XP25/Start Menu/Programs/Startup/XP25AeroSetup.cmd'
EXPECTED = {'XP25_AERO_COPY_STYLE': '0', 'XP25_AERO_COPY_THEME': '0', 'XP25_AERO_COPY_WALLPAPER': '0'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_cd(out, style, probe):
    """The install CD: the signed style, its .theme and wallpaper, the install/remove scripts, the probe."""
    cd = out / 'cd'
    (cd / 'XP25Aero').mkdir(parents=True)
    (cd / 'XP25Aero' / 'XP25Aero.msstyles').write_bytes(style)
    generate.generate_payload(cd)
    for name in ('aero-setup.cmd', 'aero-remove.cmd'):
        (cd / name).write_bytes((ROOT / 'components/aero/install' / name).read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
    (cd / 'aero_probe.exe').write_bytes(probe.read_bytes())
    iso = out / 'aero-install.iso'
    subprocess.run(['xorriso', '-as', 'mkisofs', '-quiet', '-iso-level', '3', '-J', '-R', '-V', 'XP25AERO', '-o', str(iso), str(cd)],
                   check=True)
    return iso, {f.relative_to(cd).as_posix(): sha(f.read_bytes()) for f in sorted(cd.rglob('*')) if f.is_file()}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--baseline', type=Path)
    p.add_argument('--baseline-sha256')
    p.add_argument('--update', type=Path)
    p.add_argument('--cd-only', action='store_true', help='only build the install CD (style, payload, scripts, probe)')
    p.add_argument('--style', type=Path, required=True)
    p.add_argument('--private', type=Path)
    p.add_argument('--probe', type=Path, required=True)
    p.add_argument('--timeout', type=int, default=900)
    a = p.parse_args()
    out = a.output.resolve()
    if not out.is_relative_to(ROOT / '.work') or out.exists():
        p.error('a fresh output directory under .work/ is required')
    from cryptography.hazmat.primitives import serialization
    public_blob = (ROOT / 'components/aero/xp25-vstyle-public.blob').read_bytes()
    public = vstyle_sign.blob_to_key(public_blob)
    style = a.style.read_bytes()
    if not vstyle_sign.verify(style, public):
        p.error('the style is not signed with the XP25 key')
    if a.cd_only:
        out.mkdir(parents=True)
        iso, files = build_cd(out, style, a.probe)
        (out / 'cd.json').write_text(json.dumps({'style_sha256': sha(style), 'cd': files, 'iso_sha256': sha(iso.read_bytes())}, indent=2) + '\n')
        print(iso)
        return
    if not (a.baseline and a.baseline_sha256 and a.update and a.private):
        p.error('--baseline, --baseline-sha256, --update and --private are required for an image')
    private = serialization.load_pem_private_key(a.private.read_bytes(), None)
    if vstyle_sign.key_to_blob(private.public_key()) != public_blob:
        p.error('the private key does not match components/aero/xp25-vstyle-public.blob')
    stage = a.update.resolve()
    manifest = json.loads((stage / 'manifest.json').read_text())
    if manifest.get('baseline_image_sha256') != a.baseline_sha256 or nt.sha(a.baseline) != a.baseline_sha256:
        p.error('baseline and update do not match --baseline-sha256')

    out.mkdir(parents=True)
    record = {'baseline': str(a.baseline), 'baseline_sha256': a.baseline_sha256, 'update': manifest['job'],
              'style_sha256': sha(style), 'public_key_sha256': sha(public_blob)}
    base = out / 'base.qcow2'
    subprocess.run(['cp', '--reflink=always', str(a.baseline), str(base)], check=True)
    base.chmod(0o444)
    run = out / 'setup'
    run.mkdir()
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(base), str(run / 'disk.qcow2')], check=True)

    iso, record['cd'] = build_cd(out, style, a.probe)

    offline = out / 'offline'
    (out / 'originals').mkdir()
    offline.mkdir()
    os.chdir(offline)
    with lab.partition(run / 'disk.qcow2', True) as device:
        record['update_applied'] = nt.apply_update(device, stage, manifest)
        copies = [lab.run(['ntfscat', device, path]) for path in UXTHEME]
        if copies[0] != copies[1]:
            raise SystemExit('system32 and dllcache uxtheme.dll differ; refusing to patch')
        if vstyle_sign.reference_key() not in copies[0]:
            raise SystemExit('uxtheme.dll does not hold the reference key (already patched?)')
        patched, at = vstyle_sign.patch_uxtheme(copies[0], public_blob)
        (out / 'originals' / 'uxtheme.dll').write_bytes(copies[0])
        (out / 'patched-uxtheme.dll').write_bytes(patched)
        for path in UXTHEME:
            lab.run(['ntfscp', device, str(out / 'patched-uxtheme.dll'), path])
            if lab.run(['ntfscat', device, path]) != patched:
                raise SystemExit('replacement of %s did not take effect' % path)
        record['uxtheme'] = {'original_sha256': sha(copies[0]), 'patched_sha256': sha(patched), 'key_offset': at}
        luna = lab.run(['ntfscat', device, LUNA])
        if not vstyle_sign.verify(luna, vstyle_sign.blob_to_key(vstyle_sign.reference_key())):
            raise SystemExit('the installed luna.msstyles does not carry its original signature')
        resigned = vstyle_sign.sign(luna, private)
        assert resigned[:-144] == luna[:-144] and len(resigned) == len(luna)
        (out / 'originals' / 'luna.msstyles').write_bytes(luna)
        (out / 'luna-xp25.msstyles').write_bytes(resigned)
        lab.run(['ntfscp', device, str(out / 'luna-xp25.msstyles'), LUNA])
        if lab.run(['ntfscat', device, LUNA]) != resigned:
            raise SystemExit('replacement of luna.msstyles did not take effect')
        record['luna'] = {'original_sha256': sha(luna), 'xp25_signed_sha256': sha(resigned)}
        stub = offline / 'XP25AeroSetup.cmd'
        stub.write_bytes(b'@call D:\\aero-setup.cmd\r\n')
        lab.run(['ntfscp', device, str(stub), STARTUP])

    nt.boot(run, cdrom=iso)
    lab.checkpoint(stage='aero_setup_booting')
    with lab.QMP() as q:
        nt.setup_session(run, q, a.timeout, marker='XP25_AERO_SETUP_DONE')
    subprocess.run([sys.executable, str(ROOT / 'vm/xp_lab.py'), str(run), 'finish'], check=True)
    record['image'] = str(run / 'disk.qcow2')
    record['image_sha256'] = json.loads((run / 'checkpoint.json').read_text())['disk_sha256']

    os.chdir(offline)
    with lab.partition(run / 'disk.qcow2', False) as device:
        guest = lab.run(['ntfscat', device, '/xp25/aero-setup.log']).decode(errors='replace')
        probe = lab.run(['ntfscat', device, '/xp25/aero-probe.log']).decode(errors='replace')
        found = nt.markers((run / 'serial.log').read_text(errors='replace') + guest)
        installed = {path: sha(lab.run(['ntfscat', device, path])) for path in
                     ('/WINDOWS/Resources/Themes/XP25Aero/XP25Aero.msstyles', '/WINDOWS/Resources/Themes/XP25 Aero.theme',
                      '/WINDOWS/Web/Wallpaper/XP25 Aero.bmp')}
        gone = not nt.exists(device, STARTUP)
    record['setup_markers'] = found
    record['probe_log'] = probe.splitlines()
    record['installed'] = installed
    checks = {k: found.get(k) == v for k, v in EXPECTED.items()}
    checks['style_installed'] = installed['/WINDOWS/Resources/Themes/XP25Aero/XP25Aero.msstyles'] == sha(style)
    checks['luna_signature_accepted'] = any(l.startswith('XP25_AERO_CHECK=0x00000000') and 'luna' in l.lower() for l in probe.splitlines())
    checks['xp25aero_signature_accepted'] = any(l.startswith('XP25_AERO_CHECK=0x00000000') and 'xp25aero' in l.lower()
                                                for l in probe.splitlines())
    checks['enumerated'] = any(l.startswith('XP25_AERO_ENUM ') and 'XP25Aero' in l for l in probe.splitlines())
    checks['startup_stub_removed'] = gone
    record['checks'] = checks
    record['finished'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    (out / 'image.json').write_text(json.dumps(record, indent=2) + '\n')
    if not all(checks.values()):
        raise SystemExit('checks failed: %s' % json.dumps(checks))
    print(json.dumps({'image': record['image'], 'sha256': record['image_sha256'], 'checks': checks}, indent=2))


if __name__ == '__main__':
    main()
