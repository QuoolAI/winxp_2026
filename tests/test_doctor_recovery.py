"""Round-trip an inert damaged copy of the native agent in an offline child."""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'build'))
from doctorai_recovery import digest, lab, recover, sha


def exercise(reference,out,incident=None,component='DoctorAI.exe',on_damage=None):
    if not reference.is_relative_to(ROOT/'.work') or not out.is_relative_to(ROOT/'.work'):
        raise ValueError('private images required')
    if component not in ('DoctorAI.exe','user32.dll'): raise ValueError('invalid recovery fixture')
    out.mkdir(parents=True,exist_ok=False,mode=0o700)
    original=Path.cwd()
    try:
        os.chdir(out)
        damaged=out/'inert-test.qcow2'
        lab.run(['qemu-img','create','-f','qcow2','-F','qcow2','-b',reference,damaged])
        fixture=out/'inert.txt'
        fixture.write_bytes(b'DoctorAI recovery test. Inert data only.\r\n')
        target='/WINDOWS/system32/'+component
        with lab.partition(reference,False) as part:
            original_hash=digest(lab.run(['ntfscat',part,target]))
        with lab.partition(damaged,True) as part:
            lab.run(['ntfscp','-t',part,fixture,target])
            if digest(lab.run(['ntfscat',part,target]))!=sha(fixture) or original_hash==sha(fixture):
                raise RuntimeError('disposable fixture change was not observed')
        damaged.chmod(0o400)
        before=sha(damaged)
        if on_damage is not None: incident=on_damage()
        r=recover(reference,damaged,before,out/'repair',[component],incident)
        c=r['components'][component]
        assert c['restored'] and c['previous']==sha(fixture)
        evidence=out/'repair'/c['evidence']
        assert evidence.read_bytes()==fixture.read_bytes() and not evidence.stat().st_mode&0o377
        assert c['readback']==original_hash
        with lab.partition(damaged,False) as part:
            assert digest(lab.run(['ntfscat',part,target]))==sha(fixture)
        assert sha(damaged)==before
        (out/'verified.json').write_text(json.dumps({'repair_readback':True,'original_evidence_verified':True,
            'undo_by_selecting_previous_image':True,'isolated_prior_bytes':sha(evidence),
            'repaired_disk_sha256':r['disk_sha256']},indent=2)+'\n')
    finally:
        os.chdir(original)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--reference',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--incident',type=int)
    a=p.parse_args()
    exercise(a.reference.resolve(),a.output.resolve(),a.incident)
