"""Connect a disposable XP guest to a dedicated TLS analyst and local model VM."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import Request, urlopen

import xp_lab
from aero_visual import sha

ROOT=Path(__file__).resolve().parents[1]

def recovery_case(image,directory,endpoint,env):
    """Correlate a real offline file change, restoration and owner-only receipt."""
    sys.path.insert(0,str(ROOT/'tests'))
    from test_doctor_recovery import exercise
    cli=[sys.executable,str(ROOT/'components/doctorai/server/doctorctl.py'),'--server',endpoint]
    def observed():
        sample=directory/'offline-observation.json'
        sample.write_text(json.dumps({'schema':1,'seconds':1,'sensors':{
            'process':'unavailable','run_key':'unavailable','security_log':'unavailable','protected_files':'partial'},
            'signals':{'protected_metadata_change':1}})+'\n')
        return json.loads(subprocess.check_output(cli+['submit',str(sample)],env=env))['id']
    exercise(image,directory/'recovery',component='user32.dll',on_damage=observed)
    report=directory/'recovery/repair/recovery.json'
    original=json.loads(report.read_text())
    subprocess.run(cli+['record-recovery',str(report)],env=env,check=True,stdout=subprocess.DEVNULL)
    rows=json.loads(subprocess.check_output(cli+['recoveries',str(original['incident'])],env=env))['recoveries']
    if (len(rows)!=1 or rows[0]['operator_report']['repaired_sha256']!=original['disk_sha256'] or
            rows[0]['operator_report']['components']['user32.dll']['readback']!=original['components']['user32.dll']['known_good']):
        raise RuntimeError('recovery receipt did not match the guest bytes')
    (directory/'recovery-receipt.json').write_text(json.dumps(rows[0],indent=2)+'\n')

def run(media,image,directory,corpus_probe=None,positive=None,recovery=False):
    if any(not path.is_relative_to(ROOT/'.work') for path in (media,image,directory)):
        raise ValueError('use private engineer-owned work directories')
    if bool(corpus_probe)!=bool(positive): raise ValueError('supply both evaluation inputs')
    manifest=json.loads((media/'media.json').read_text())
    if manifest['smoke_test_seed'] or not manifest.get('model_media') or sha(media/'seed.iso')!=manifest['seed_sha256']:
        raise ValueError('the paired lab needs its TLS service seed and model media')
    if sha(Path(manifest['model_media']))!=manifest['model_media_sha256'] or sha(media/'base.qcow2')!=manifest['base_sha256']:
        raise ValueError('server base or model media changed')
    directory.mkdir(mode=0o700,exist_ok=False)
    evaluation=None
    old=Path.cwd()
    os.chdir(directory)
    try:
        xp_lab.run(['qemu-img','create','-f','qcow2','-F','qcow2','-b',media/'disk.qcow2','server.qcow2'])
        with socket.socket() as probe:
            probe.bind(('127.0.0.1',0))
            port=probe.getsockname()[1]
        argv=['qemu-system-x86_64','-name','DoctorAI-Paired-Analyst','-machine','q35','-accel','kvm','-cpu','host',
              '-m','2560','-smp','2','-display','none','-monitor','none','-qmp','unix:qmp.sock,server=on,wait=off',
              '-netdev',f'user,id=local,restrict=on,hostfwd=tcp:127.0.0.1:{port}-:8785','-device','virtio-net-pci,netdev=local',
              '-serial','file:serial.log','-drive','file=server.qcow2,if=virtio,format=qcow2',
              '-drive',f"file={media/'seed.iso'},media=cdrom,readonly=on,format=raw",
              '-drive',f"file={manifest['model_media']},media=cdrom,readonly=on,format=raw",'-no-reboot']
        (directory/'command.json').write_text(json.dumps(argv,indent=2))
        env=dict(os.environ)
        env['DOCTORAI_CLIENT_TOKEN']=json.loads((media/'client-tokens.json').read_text())['first']
        ctx=ssl.create_default_context(cafile=env['SSL_CERT_FILE'])
        endpoint=f'https://127.0.0.1:{port}'
        with (directory/'qemu.log').open('w') as log, subprocess.Popen(argv,stdout=log,stderr=log) as vm:
            try:
                request=Request(endpoint+'/v1/incidents',headers={'Authorization':'Bearer '+env['DOCTORAI_CLIENT_TOKEN']})
                for _ in range(150):
                    if vm.poll() is not None: raise RuntimeError('analyst exited during bootstrap')
                    try:
                        with urlopen(request,context=ctx,timeout=3) as reply:
                            if reply.status==200: break
                    except (URLError,OSError): pass
                    time.sleep(2)
                else: raise TimeoutError('private TLS analyst bootstrap')
                with (directory/'xp-lab.log').open('w') as stream:
                    subprocess.run([sys.executable,str(ROOT/'vm/doctorai_lab.py'),'--image',str(image),'--relay',
                                    '--analyst-url',endpoint,'--output',str(directory/'xp')]+
                                   (['--corpus-probe',str(corpus_probe)] if corpus_probe else []),env=env,
                                   cwd=ROOT,check=True,stdout=stream,stderr=stream,timeout=600)
                if corpus_probe:
                    sys.path.insert(0,str(ROOT/'tests'))
                    from doctor_model_evaluation import evaluate
                    secondary=json.loads((media/'client-tokens.json').read_text())['second']
                    evaluation=evaluate(directory/'xp/corpus.json',positive,endpoint,secondary,ctx,directory/'model-evaluation.json')
                if recovery: recovery_case(image,directory,endpoint,env)
            finally:
                if vm.poll() is None:
                    with xp_lab.QMP() as q: q.call('system_powerdown')
                    try: vm.wait(timeout=80)
                    except subprocess.TimeoutExpired:
                        vm.terminate(); vm.wait(timeout=15); raise
        if 'Power down' not in (directory/'serial.log').read_text(errors='replace'):
            raise RuntimeError('missing analyst shutdown')
        (directory/'image-check.log').write_bytes(xp_lab.run(['qemu-img','check','server.qcow2']))
        (directory/'server.qcow2').chmod(0o400)
        (directory/'verified.json').write_text(json.dumps({'xp':json.loads((directory/'xp/checks.json').read_text()),
            'server_disk_sha256':sha(directory/'server.qcow2'),'analysis_vm_shutdown':True,
            'offline_recovery_receipt':recovery,'controlled_model_evaluation':evaluation},indent=2))
    finally: os.chdir(old)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('media','image','output'): p.add_argument('--'+n,required=True,type=Path)
    p.add_argument('--corpus-probe',type=Path)
    p.add_argument('--positive',type=Path)
    p.add_argument('--recovery-fixture',action='store_true')
    args=p.parse_args()
    run(args.media.resolve(),args.image.resolve(),args.output.resolve(),
        args.corpus_probe.resolve() if args.corpus_probe else None,args.positive.resolve() if args.positive else None,
        args.recovery_fixture)
