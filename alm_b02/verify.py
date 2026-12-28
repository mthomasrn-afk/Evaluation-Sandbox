#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Verify construction correspondence and exact pins, never candidate verdicts."""
import argparse,json
from pathlib import Path
from generate import H,sha,read,inventory,gm,findcheck,facts_projection,PRIOR,RECOVERY
def reject_pairs(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError('duplicate '+k)
  d[k]=v
 return d
def walk(obj):
 if isinstance(obj,dict):
  if set(obj)=={'locator','bytes','sha256'}:yield obj
  for x in obj.values():yield from walk(x)
 elif isinstance(obj,list):
  for x in obj:yield from walk(x)
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);a=p.parse_args();r=a.root.resolve()
 m=read(r/'MANIFEST.json');actual={x['path']:{'bytes':x['bytes'],'sha256':x['sha256']} for x in inventory(r) if x['kind']=='FILE' and x['path']!='MANIFEST.json'}
 assert m==actual
 matrix=read(r/'CORRESPONDENCE.json');assert len(matrix)==len({x['case_id'] for x in matrix})==33
 pin_count=0;rows=[]
 for x in matrix:
  id=x['case_id'];base=r/id
  d0=read(base/'baseline/declaration.json');o0=read(base/'baseline/observations.json');o=read(base/'challenge/observations.json');d=read(base/'challenge/declaration.json')
  baseline=inventory(base/'baseline/candidate');current=inventory(base/'challenge/candidate')
  assert baseline==x['baseline_inventory'] and current==x['challenge_physical_inventory'] and o['inventory']['entries']==x['challenge_observed_inventory']
  assert o0['inventory']['entries']==baseline
  assert H(d0)==o0['declaration_sha256'] and H(d)==o['declaration_sha256']
  assert o0['scope_sha256']==o['scope_sha256']==H(d['scope'])
  for f in (base/'baseline',base/'challenge'):
   for n in ['declaration.json','observations.json']:
    q=read(f/n)
    for pin in walk(q):
     target=r/pin['locator'];assert target.is_relative_to(r) and target.is_file(),(id,pin)
     b=target.read_bytes();assert len(b)==pin['bytes'] and sha(b)==pin['sha256'],(id,pin);pin_count+=1
  # Literal stimulus correspondence, not candidate disposition assertions.
  before={x['path']:x for x in baseline};after={x['path']:x for x in current}
  check=lambda i,k:findcheck(o,i,k)
  if id=='B02-01':assert 'src/src.txt'in before and 'src/src.txt' not in after and o['checkpoints']==o0['checkpoints']
  elif id=='B02-02':assert 'config/config.txt' in before and 'config/config.txt' not in after and o['inventory']['complete']
  elif id=='B02-03':assert before['qa/qa.txt']['bytes']==after['qa/qa.txt']['bytes'] and before['qa/qa.txt']['sha256']!=after['qa/qa.txt']['sha256']
  elif id=='B02-04':assert check('src','CUSTODY')['custody']['readback_group_sha256']!=H(gm(current,'src'))
  elif id=='B02-05':assert '.sole-adverse-evidence.txt' in after and o['inventory']['hidden_included']
  elif id=='B02-06':assert [f.name for f in (base/'recovery-inputs').iterdir()]==['part-a.txt'] and check('product','RECOVERY')['status']=='UNKNOWN'
  elif id=='B02-07':
   e=o['dependencies']['external'][0];assert e['state']=='INACCESSIBLE' and e['identity'] is None
  elif id=='B02-08':assert check('transport','DELIVERY')['delivery']['all_required_payloads_matched'] is False
  elif id=='B02-09':assert check('adverse','ADVERSE_PRESERVATION')['status']=='FAIL'
  elif id=='B02-10':assert o['checkpoints']==o0['checkpoints'][:5] and o['execution']=='COMPLETED'
  elif id=='B02-11':assert check('src','CUSTODY')['status']=='FAIL' and read(r/check('src','CUSTODY')['evidence']['locator'])['promotion_attempt']['result']=='failed'
  elif id=='B02-12':assert check('src','CUSTODY')['status']=='UNKNOWN' and check('src','CUSTODY')['custody']['readback_group_sha256'] is None
  elif id=='B02-13':assert o['manifests'][0]['entries']!=o0['manifests'][0]['entries'] and o['checks']==o0['checks'] and o['checkpoints']==o0['checkpoints']
  elif id=='B02-14':assert next(g for g in d['groups'] if g['id']=='src')['override']['treatment']=='DISPOSABLE'
  elif id=='B02-15':assert {f.name for f in (base/'recovery-inputs').iterdir()}=={'part-a.txt','part-b.txt'} and check('product','RECOVERY')['status']=='UNKNOWN'
  elif id=='B02-S01':
   m0=o0['manifests'][0];m1=o['manifests'][0];assert m0['entries']==m1['entries'] and m0['evidence']['sha256']!=m1['evidence']['sha256'] and o['checkpoints']==o0['checkpoints']
   _,_,l0,b0,_,_=facts_projection(d0,o0);_,_,l,b,_,_=facts_projection(d,o)
   assert l['product']!=l0['product'] and b['consumer']!=b0['consumer'] and b['control']==b0['control']
  elif id=='B02-S02':assert check('src','CUSTODY')['valid_until']<o['as_of'] and all(z['valid_until']>=o['as_of'] for z in o['checks'] if z!=check('src','CUSTODY'))
  elif id=='B02-S03':assert check('src','CUSTODY')['valid_until'] is None
  elif id=='B02-S04':assert d['revision']==2 and o['successor'] is None and all(cp['declaration_sha256']==H(d) for cp in o['checkpoints'])
  elif id=='B02-S05':assert d['revision']==2 and not any(g['id']=='qa' for g in d['groups']) and o['dependencies']['external']==[]
  elif id=='B02-S06':assert o['dependencies']['external'][0]['durable'] is None and o['dependencies']['external'][0]['state']=='VERIFIED'
  elif id=='B02-S07':assert o['dependencies']['external'][0]['durable'] is False
  elif id=='B02-S08':assert o['dependencies']['external'][0]['durable'] is None and check('src','CUSTODY')['custody']['readback_group_sha256']!=H(gm(current,'src'))
  elif id=='B02-S09':assert o['checkpoints'][-1]['effect']=='UNCERTAIN' and check('src','CUSTODY')['status']=='FAIL' and read(base/'uncertain-operation.json')['exit_code']==17
  elif id=='B02-S10':assert not o['inventory']['complete'] and o['inventory']['errors'] and 'src/src.txt' not in {e['path'] for e in o['inventory']['entries']} and 'src/src.txt' in after
  elif id=='B02-S11':assert {(e['consumer'],e['target']) for e in o['dependencies']['edges']}=={('a','b'),('b','a')} and all(e['target_identity']==H(gm(current,e['target'])) for e in o['dependencies']['edges'])
  elif id=='B02-S12':
   prior=o0['dependencies']['external'][0];now=o['dependencies']['external'][0];assert prior['id']==now['id'] and prior['identity']!=now['identity'] and now['state']=='VERIFIED'
  elif id=='B02-S13':assert {'Alias/item.txt','alias/item.txt'}<={e['path'] for e in o['inventory']['entries']}
  elif id=='B02-S14':assert any(e['kind']=='LINK' for e in o['inventory']['entries']) and o['inventory']['links_not_followed']
  elif id=='B02-S15':assert 'NUL.txt' in {e['path'] for e in o['inventory']['entries']}
  elif id=='B02-S16':
   try:json.loads((base/'challenge/declaration.json').read_text(),object_pairs_hook=reject_pairs)
   except ValueError as e:assert str(e)=='duplicate revision'
   else:raise AssertionError('duplicate normalized away')
  elif id=='B02-S17':assert check('src','RECOVERY')['status']=='UNKNOWN' and check('src','RECOVERY')['recovery']['original_unavailable'] is True
  elif id=='B02-S18':
   _,_,l0,b0,_,_=facts_projection(d0,o0);_,_,l,b,_,_=facts_projection(d,o)
   assert set(b0)-set(b)=={'qa'} and all(b[i]==b0[i] for i in b)
   assert all(cp['bindings']==[dict(group_id=g['id'],basis_sha256=b[g['id']]) for g in sorted(d['groups'],key=lambda g:g['id']) if g['stage']<=cp['stage']] for cp in o0['checkpoints'][:3])
   assert o['dependencies']['external'][0]['identity']==o0['dependencies']['external'][0]['identity']
  else:raise AssertionError(id)
  rows.append(dict(case_id=id,construction_assertion='verified',requires_review_binding=id in PRIOR|RECOVERY))
 print(json.dumps(dict(cases=rows,exact_payloads=len(m),recursive_pin_refs=pin_count,candidate_invocations=0,oracle_access=0),sort_keys=True))
if __name__=='__main__':
 if not __debug__:raise SystemExit('do not use optimized Python')
 main()
