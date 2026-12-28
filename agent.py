"""Offline, advisory PAN-OS normalized rulebase hygiene analyzer."""
import argparse, csv, json
FIELDS = ('from_zone','to_zone','source','destination','application','service')

def norm(value):
    return frozenset(x.strip().lower() for x in (value or '').split(';') if x.strip())

def enabled(row):
    return row.get('disabled','').strip().lower() in ('no','false','0')

def scope(row):
    return (row.get('device',''), row.get('vsys',''), row.get('rulebase',''))

def covers(a,b):
    return all('any' in a[k] or ('any' not in b[k] and b[k] <= a[k]) for k in FIELDS)

def analyze(rows):
    findings=[]; previous=[]
    for pos,r in enumerate(rows,1):
        name=r.get('name') or f'row-{pos}'; sc=scope(r)
        if not all(sc):
            findings.append(dict(rule=name,kind='incomplete_scope',reason='Device, vsys and rulebase required; cross-rule checks skipped.')); continue
        if not enabled(r): continue
        values={k:norm(r.get(k)) for k in FIELDS}
        if not all(values.values()) or not r.get('action'):
            findings.append(dict(rule=name,kind='incomplete_rule',reason='Missing match fields or action; overlap checks skipped.')); continue
        if r.get('advanced_match','').strip().lower() != 'none':
            findings.append(dict(rule=name,kind='unsupported_match',reason='Set advanced_match=none only if all other match dimensions are unrestricted; overlap checks skipped.')); continue
        for old,ov in previous:
            if scope(old)!=sc: continue
            if values==ov and r['action'].lower()==old['action'].lower():
                findings.append(dict(rule=name,kind='duplicate_candidate',earlier=old['name'],reason='Identical normalized match fields and action; review non-match settings.'))
            if covers(ov,values):
                findings.append(dict(rule=name,kind='shadow_candidate',earlier=old['name'],reason='Earlier enabled rule covers modeled fields; verify effective order, objects and unmodeled conditions.'))
                break
        hits=r.get('hits','').strip(); days=r.get('observation_days','').strip(); reset=r.get('counter_reset','').strip().lower()
        if r['action'].lower()=='allow':
            try:
                h,d=int(hits),int(days)
                if h==0 and d>0 and reset=='no':
                    findings.append(dict(rule=name,kind='zero_hit_candidate',reason=f'Zero hits over {d} reported days; validate coverage, HA peers and business need.'))
                elif h<0 or d<=0 or reset not in ('yes','no'): raise ValueError()
            except ValueError:
                findings.append(dict(rule=name,kind='usage_unknown',reason='Missing or invalid hit count, observation window or reset status.'))
        previous.append((dict(r,name=name),values))
    return findings

def main():
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('csv'); args=parser.parse_args()
    with open(args.csv,newline='',encoding='utf-8-sig') as f: print(json.dumps(analyze(csv.DictReader(f)),indent=2))
if __name__=='__main__': main()
