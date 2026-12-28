# SPDX-License-Identifier: GPL-3.0-only
"""Independent disclosed fixture projections from accepted A02-R2 documentary helper."""
import copy,json,hashlib
V='1.2.0';TIME='2026-01-01T00:00:00Z';END='2026-01-01T00:10:00Z'
def cj(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
def H(x):return hashlib.sha256(cj(x)).hexdigest()
def sha(b):return hashlib.sha256(b).hexdigest()
PAYLOADS={}
def pin(label,x):
 # Hash exact canonical documentary bytes, no raw native evidence asserted.
 b=cj(x)+b'\n';loc='fixture://r2/'+label
 assert loc not in PAYLOADS or PAYLOADS[loc]==x
 PAYLOADS[loc]=x
 return {'locator':loc,'bytes':len(b),'sha256':sha(b)}
def normalized(rows):
 a=copy.deepcopy(rows)
 for x in a:
  x['required_identity_ids']=sorted(x['required_identity_ids']);x['required_identities']=sorted(x['required_identities'],key=lambda y:y['id'])
  if x['origin_inventory_members'] is not None:x['origin_inventory_members']=sorted(x['origin_inventory_members'],key=lambda y:y['path'])
 return sorted(a,key=lambda x:(x['origin_revision'],x['origin_declaration_sha256'],x['group_id']))
def registry(rows,complete=True,verified=True):
 rows=normalized(rows);return dict(records=rows,registry_sha256=H(rows),complete=complete,verified=verified)
def union(p):
 a=p['carried_history'];b=p['new_removed_history']['registry'];return registry(a['records']+b['records'],a['complete'] and b['complete'],a['verified'] and b['verified'])
def nom(res):
 return sorted([dict(origin_revision=x['origin_revision'],origin_declaration_sha256=x['origin_declaration_sha256'],group_id=x['group_id'],prior_basis_sha256=x['prior_basis_sha256'],bindings=sorted([dict(required_identity_id=b['required_identity_id'],external_id=b['external_id']) for b in x['survivor_bindings']],key=lambda z:z['required_identity_id'])) for x in res],key=lambda x:(x['origin_revision'],x['origin_declaration_sha256'],x['group_id']))
def calc(d,o,hr,version=V):
 """Only formula for existing disclosed four-group example; no semantic reconciler."""
 scope=H(d['scope']);gs={g['id']:g for g in d['groups']};ids=set(gs)
 resolved={};ih={};local={};M={}
 role={'SOURCE':('RETAIN',['CUSTODY']),'ACCEPTED_PRODUCT':('REVIEW',['QUALIFICATION']),'QUALIFICATION':('RETAIN',['CUSTODY','QUALIFICATION']),'INTERMEDIATE':('DISPOSABLE',[])}
 for i,g in gs.items():
  t,checks=role[g['role']];checks=set(checks)|{'IDENTITY'}
  for level in ('TEMPLATE','PROJECT'):
   for default in d['defaults']:
    if default['role']==g['role'] and default['level']==level:checks.update(default['checks']);t=default.get('treatment',t)
  adj=None
  if g['override']:
   ov=g['override'];checks.update(ov['checks']);t=ov.get('treatment',t);adj=ov['adjudication']
   if adj:checks.add('EXCEPTION')
  if t=='RETAIN':checks.add('CUSTODY')
  if g['recovery_policy']!='NONE':checks.add('RECOVERY')
  mem=dict(g['membership'],members=sorted(g['membership']['members'],key=lambda a:a['path']))
  resolved[i]=dict(id=i,role=g['role'],root=g['root'],stage=g['stage'],membership=mem,recovery_policy=g['recovery_policy'],treatment=t,required_checks=sorted(checks),depends_on=sorted(g['depends_on']),adjudication=adj)
  ih[i]=H(sorted([dict(x,path=x['path'][len(g['root'])+1:]) for x in o['inventory']['entries'] if x['path'].startswith(g['root']+'/')],key=lambda x:x['path']))
  m=next((x for x in o['manifests'] if x['group_id']==i),None)
  if m:M[i]=dict(group_id=i,slot=m['slot'],producer_stage=m['producer_stage'],complete=m['complete'],evidence=m['evidence'],membership_sha256=H(sorted(m['entries'],key=lambda x:x['path'])))
  local[i]=H(dict(basis_version=version,scope_sha256=scope,group=resolved[i],inventory_sha256=ih[i],manifest=M.get(i)))
 dp=o['dependencies'];edges=sorted(dp['edges'],key=lambda x:(x['consumer'],x['target']));exids={x['id'] for x in dp['external']}
 D={k:dp[k] for k in ('scope_id','complete_inbound','complete_outbound','complete_protected')}
 D.update(projects=sorted(dp['projects']),edges=edges,external=sorted([{k:v for k,v in x.items() if k not in ('observed_at','valid_until','evidence')} for x in dp['external']],key=lambda x:x['id']),unresolved=sorted(dp['unresolved']),protected_ids=sorted(d['protected_ids']))
 graph={i:{e['target'] for e in edges if e['consumer']==i} for i in ids|exids}
 def reach(i):
  a={i}
  while True:
   b=a|{j for k in a for j in graph.get(k,set())}
   if a==b:return a
   a=b
 # Continuing consumers require surviving dependencies, including an intermediate work group.
 for i in ids:
  if any(i!=j and i in reach(j) for j in ids|exids if j in exids or resolved[j]['treatment']=='RETAIN'):
   resolved[i]['required_checks']=sorted(set(resolved[i]['required_checks'])|{'CUSTODY'})
  local[i]=H(dict(basis_version=version,scope_sha256=scope,group=resolved[i],inventory_sha256=ih[i],manifest=M.get(i)))
 bs={}
 for i in ids:
  R=reach(i);E=[x for x in edges if x['consumer'] in R or x['target'] in R];ends={k for a in E for k in (a['consumer'],a['target'])}
  bs[i]=H(dict(basis_version=version,scope_sha256=scope,local=[dict(id=j,local_basis_sha256=local[j]) for j in sorted(R&ids)],edges=E,external=[a for a in D['external'] if a['id'] in R|ends],scope={k:D[k] for k in ('scope_id','projects','complete_inbound','complete_outbound','complete_protected','unresolved','protected_ids')}))
 build=dict(basis_version=version,scope_sha256=scope,declaration_sha256=H(d),groups=[dict(id=i,basis_sha256=bs[i]) for i in sorted(bs)],dependencies=D,execution=o['execution'],successor=o['successor'])
 if version==V:
  p=o['prior'];build['history']=dict(registry=hr,prior_result=p['result'] if p else None,new_removed_evidence=p['new_removed_history']['evidence'] if p and p['new_removed_history'] else None)
 return dict(ih=ih,local=local,group=bs,build=H(build),M=M,resolved=resolved)
STAGES=['FBEP-0-AUTHORITY','FBEP-1-INPUTS','FBEP-2-BUILD','FBEP-3-VALIDATION','FBEP-4-ACCEPTANCE','FBEP-5-LEARNING-FOLD','FBEP-6-CLOSEOUT-CONTINUITY']
