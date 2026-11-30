#!/usr/bin/env python3
"""Recover pinned XP components into a new offline engineering overlay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
from install_branding_overlay import lab, sha
from doctorai_image import NATIVE

ROOT=Path(__file__).resolve().parents[1]
COMPONENTS=('ntdll.dll','user32.dll','win32k.sys','winlogon.exe','DoctorAI.exe')


def digest(data):
    return hashlib.sha256(data).hexdigest()

def read_component(device,target):
    command=['ntfscat',str(device),target]
    with Path('recovery-read.log').open('ab') as errors:
        with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=errors) as child:
            data=child.stdout.read(16*1024*1024+1)
            oversized=len(data)>16*1024*1024
            if oversized: child.terminate()
            child.stdout.close()
            status=child.wait()
    lab.record({'argv':command,'rc':status,'bytes_read':len(data)})
    if oversized: raise ValueError('protected component exceeds the 16 MiB recovery limit')
    if status: raise RuntimeError('could not read '+target)
    return data


def lineage(disk):
    info=json.loads(subprocess.check_output(['qemu-img','info','--output=json','--backing-chain',str(disk)]))
    return [Path(item['filename']).resolve() for item in info]


def recover(reference, damaged, damaged_hash, output, components, incident):
    if not reference.is_relative_to(ROOT/'.work') or not damaged.is_relative_to(ROOT/'.work') or not output.is_relative_to(ROOT/'.work'):
        raise ValueError('use private DoctorAI engineering images')
    manifest=json.loads((reference.parent/'image.json').read_text())
    names=set(manifest['files'])
    if not set(NATIVE)<=names or names-set(NATIVE)-{'xp25hal.dll','xp25krnl.exe'}:
        raise ValueError('unexpected installed component names')
    if damaged.stat().st_mode&0o222 or reference.stat().st_mode&0o222:
        raise ValueError('both inputs must be frozen')
    if not components or any(c not in COMPONENTS for c in components) or len(set(components))!=len(components):
        raise ValueError('select one or more distinct protected components')
    if sha(damaged)!=damaged_hash or sha(reference)!=manifest['disk_sha256']:
        raise ValueError('frozen input hash mismatch')
    chain=lineage(damaged)
    if reference not in chain[1:] or any(p.stat().st_mode&0o222 for p in chain):
        raise ValueError('damaged overlay must descend from the frozen reference')
    reference_chain=chain[chain.index(reference):]
    if len(reference_chain)>1:
        if reference_chain[1]!=Path(manifest['base']).resolve() or sha(reference_chain[1])!=manifest['base_sha256']:
            raise ValueError('unverified baseline')
    elif 'backing_file' not in manifest or manifest['backing_file'] is not None:
        raise ValueError('missing standalone image record')
    output.mkdir(parents=True,exist_ok=False,mode=0o700)
    old=Path.cwd()
    report={'status':'preparing','reference':str(reference),'reference_sha256':manifest['disk_sha256'],
            'unchanged_input':str(damaged),'input_sha256':damaged_hash,'incident':incident,'components':{}}
    try:
        os.chdir(output)
        disk=output/'disk.qcow2'
        golden={}
        with lab.partition(reference,False) as part:
            for c in components:
                data=read_component(part,'/WINDOWS/system32/'+c)
                if not data: raise ValueError('empty reference component')
                gold=output/(c+'.known-good')
                gold.write_bytes(data)
                gold.chmod(0o400)
                golden[c]=(gold,digest(data))
                if c in manifest['files'] and golden[c][1]!=manifest['files'][c]:
                    raise ValueError('unexpected bytes in reference for '+c)
        lab.run(['qemu-img','create','-f','qcow2','-F','qcow2','-b',damaged,disk])
        with lab.partition(disk,True) as part:
            for c in components:
                target='/WINDOWS/system32/'+c
                prior=read_component(part,target)
                before=digest(prior)
                gold,expected=golden[c]
                if before!=expected:
                    vault=output/'evidence'
                    vault.mkdir(mode=0o700,exist_ok=True)
                    saved=vault/(before+'.bin')
                    if not saved.exists():
                        with saved.open('xb') as stream:
                            stream.write(prior)
                            stream.flush()
                            os.fsync(stream.fileno())
                        saved.chmod(0o400)
                    if sha(saved)!=before: raise RuntimeError('evidence readback failed for '+c)
                    lab.run(['ntfscp','-t',part,gold,target])
                after=digest(read_component(part,target))
                if after!=expected: raise RuntimeError('repair readback failed for '+c)
                report['components'][c]={'previous':before,'known_good':expected,'readback':after,
                                         'restored':before!=expected,
                                         'evidence':str(saved.relative_to(output)) if before!=expected else None}
            # A damaged descendant may have other changes. Record its actual bytes.
            files={name:digest(read_component(part,'/WINDOWS/system32/'+name))
                   for name in manifest['files']}
        (output/'image-check.log').write_bytes(lab.run(['qemu-img','check',disk]))
        disk.chmod(0o400)
        if sha(damaged)!=damaged_hash: raise RuntimeError('input changed during recovery')
        report.update(status='verified',disk_sha256=sha(disk))
        (output/'image.json').write_text(json.dumps({'base':str(damaged),'base_sha256':damaged_hash,
            'disk_sha256':report['disk_sha256'],'files':files,'recovery_reference':str(reference)},
            indent=2)+'\n')
    except Exception as error:
        report.update(status='failed',error=str(error))
        raise
    finally:
        (output/'recovery.json').write_text(json.dumps(report,indent=2)+'\n')
        os.chdir(old)
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('reference','damaged','output'): p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--damaged-sha256',required=True)
    p.add_argument('--component',choices=COMPONENTS,action='append',required=True)
    p.add_argument('--incident',type=int,help='local incident history reference')
    a=p.parse_args()
    print(json.dumps(recover(a.reference.resolve(),a.damaged.resolve(),a.damaged_sha256,a.output.resolve(),
                             a.component,a.incident),indent=2))
