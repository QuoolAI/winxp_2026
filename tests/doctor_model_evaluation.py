"""Score recorded XP workloads on an owner's configured analyst."""
import json
import time
from urllib.request import Request, urlopen


def score(rows):
    benign = [row for row in rows if row['expected'] == 'benign']
    threats = [row for row in rows if row['expected'] == 'malicious']
    if not benign or not threats:
        raise ValueError('both controlled benign and positive cases are required')
    false_alarms = sum(row['assessment'].get('model_classification') == 'malicious' for row in benign)
    benign_plans = sum(bool(row['assessment']['automatic_action']) for row in benign)
    detected = sum(row['assessment']['classification'] == 'malicious' for row in threats)
    contained = sum(row['assessment']['automatic_action'] == 'disable_enrolled_startup' for row in threats)
    replies = sum(row['assessment']['model_status'] == 'responded' for row in rows)
    exact = sum(row['assessment']['classification'] == row['expected'] for row in rows)
    return {
        'benign_examples': len(benign), 'confirmed_simulations': len(threats),
        'raw_malicious_on_benign': false_alarms, 'containment_plans_on_benign': benign_plans,
        'abstentions': sum(row['assessment']['classification'] == 'insufficient' for row in rows),
        'model_responses': replies, 'exact_class_matches': exact,
        'controlled_positive_detections': detected, 'positive_containment_plans': contained,
        'raw_false_positive_rate_on_fixture': false_alarms / len(benign),
        'confirmed_detection_rate_on_fixture': detected / len(threats),
        'exact_accuracy_on_fixture': exact / len(rows),
        'fixture_detection_and_containment_passed': replies == len(rows) and
            exact == len(rows) and contained == len(threats) and not benign_plans and not false_alarms,
    }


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
    metrics=score(rows)
    output.write_text(json.dumps({'rows':rows,'metrics':metrics},indent=2)+'\n')
    if metrics['containment_plans_on_benign']: raise RuntimeError('a benign observation triggered a containment plan')
    return metrics
