"""Score recorded XP workloads on an owner's configured analyst."""
import json
import time
from urllib.request import Request, urlopen


def evaluate(corpus, positive, endpoint, token, context, output):
    cases=[(k,'benign',v['observation']) for k,v in json.loads(corpus.read_text()).items()]
    history=json.loads(positive.read_text())['incidents']
    confirmed=next(i for i in history if i['outcome']=='contained' and i['observation']['schema']==2)
    cases.append(('replayed_enrolled_startup','malicious',confirmed['observation']))
    rows=[]
    for name,expected,observation in cases:
        request=Request(endpoint+'/v1/investigations',data=json.dumps(observation).encode(),
                        headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
        start=time.monotonic()
        with urlopen(request,context=context,timeout=60) as response:
            if response.status!=201: raise RuntimeError('analyst did not record the test observation')
            result=json.load(response)['assessment']
        rows.append({'workload':name,'expected':expected,'latency_ms':round((time.monotonic()-start)*1000),
                     'assessment':result})
        output.write_text(json.dumps({'rows':rows},indent=2)+'\n')
    benign=[r for r in rows if r['expected']=='benign']
    metrics={'benign_examples':len(benign),'confirmed_simulations':1,
             'raw_malicious_on_benign':sum(r['assessment'].get('model_classification')=='malicious' for r in benign),
             'containment_plans_on_benign':sum(bool(r['assessment']['automatic_action']) for r in benign),
             'abstentions':sum(r['assessment']['classification']=='insufficient' for r in rows),
             'model_responses':sum(r['assessment']['model_status']=='responded' for r in rows),
             'exact_class_matches':sum(r['expected']==r['assessment']['classification'] for r in rows)}
    output.write_text(json.dumps({'rows':rows,'metrics':metrics},indent=2)+'\n')
    if metrics['containment_plans_on_benign']: raise RuntimeError('a benign observation triggered a containment plan')
    return metrics
