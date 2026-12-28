# SPDX-License-Identifier: GPL-3.0-only
"""Basis projection reused from accepted B01 functional.py (e51880008e0287177811a1a0746ab0add169831b5ebd368ad84b4df8ffaabb6b).
Only documentary fingerprint computation; no candidate import or verdict logic.
"""
import json,hashlib
def H(x):
 return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()
ROLES={'SOURCE':('RETAIN',['CUSTODY']),'CONFIG':('RETAIN',['CUSTODY']),'DEPENDENCY_DEFINITION':('RETAIN',['CUSTODY']),'DEPENDENCY_ASSET':('RETAIN',['CUSTODY']),'ACCEPTED_PRODUCT':('REVIEW',['QUALIFICATION']),'QUALIFICATION':('RETAIN',['CUSTODY','QUALIFICATION']),'ADVERSE':('RETAIN',['CUSTODY','ADVERSE_PRESERVATION']),'CONTINUITY':('RETAIN',['CUSTODY','CONTINUITY']),'INTERMEDIATE':('DISPOSABLE',[]),'TRANSPORT':('DELIVERY_PENDING',['DELIVERY']),'ROUTINE_LOG':('DISPOSABLE',[]),'INSTALLATION':('DISPOSABLE',['RECOVERY']),'CACHE':('DISPOSABLE',['RECOVERY']),'UNEXPECTED':('REVIEW',['EXCEPTION'])}
def registry(rows,complete=True,verified=True):
 import copy
 r=copy.deepcopy(rows)
 for x in r:
  x['required_identity_ids']=sorted(x['required_identity_ids']);x['required_identities']=sorted(x['required_identities'],key=lambda v:v['id'])
  if x['origin_inventory_members'] is not None:x['origin_inventory_members']=sorted(x['origin_inventory_members'],key=lambda v:v['path'])
 r.sort(key=lambda x:(x['origin_revision'],x['origin_declaration_sha256'],x['group_id']))
 return dict(records=r,registry_sha256=H(r),complete=complete,verified=verified)
def history(d,o):
 p=o['prior']
 if p is None:return registry([],d['revision']==1,d['revision']==1)
 a=p['carried_history'];b=p['new_removed_history'];
 if a is None:return registry([],False,False)
 if d['revision']==1:return a
 if b is None:return registry(a['records'],False,False)
 return registry(a['records']+b['registry']['records'],a['complete'] and b['registry']['complete'],a['verified'] and b['registry']['verified'])
def facts_projection(d,o):
 # Independent literal basis calculation from contract formulas; no candidate import.
 scope=H(d['scope']);dp=o['dependencies']; gs={g['id']:g for g in d['groups']};ids=set(gs);exids={x['id'] for x in dp['external']}
 ed=sorted(dp['edges'],key=lambda x:(x['consumer'],x['target']));graph={i:{a['target'] for a in ed if a['consumer']==i} for i in ids|exids}
 def reach(i):
  a={i}
  while True:
   b=a|{t for k in a for t in graph.get(k,set())}
   if a==b:return a
   a=b
 cfg={}
 for i,g in gs.items():
  treatment,req=ROLES[g['role']];req=set(req)|{'IDENTITY'}
  for level in ('TEMPLATE','PROJECT'):
   for x in d['defaults']:
    if x['level']==level and x['role']==g['role']:
     req.update(x['checks']);new=x.get('treatment',treatment)
     # Normative refusal of a weaker default retains original resolved classification.
     if new==treatment or treatment=='DISPOSABLE' and new in ('REVIEW','RETAIN'):treatment=new
  adj=None
  if g['override']:
   v=g['override'];treatment=v.get('treatment',treatment);req.update(v['checks']);adj=v['adjudication']
   if adj is not None:req.add('EXCEPTION')
  if treatment=='RETAIN':req.add('CUSTODY')
  if g['recovery_policy']!='NONE':req.add('RECOVERY')
  cfg[i]=dict(id=i,role=g['role'],root=g['root'],stage=g['stage'],membership=dict(g['membership'],members=sorted(g['membership']['members'],key=lambda a:a['path'])),recovery_policy=g['recovery_policy'],treatment=treatment,required_checks=sorted(req),depends_on=sorted(g['depends_on']),adjudication=adj)
 for i in ids|exids:
  if i in exids or cfg[i]['treatment']=='RETAIN':
   for j in (reach(i)-{i})&ids:cfg[j]['required_checks']=sorted(set(cfg[j]['required_checks'])|{'CUSTODY'})
 ih={};local={};M={}
 for i,g in gs.items():
  members=sorted([dict(a,path=a['path'][len(g['root'])+1:]) for a in o['inventory']['entries'] if a['path'].startswith(g['root']+'/')],key=lambda a:a['path'])
  ih[i]=H(members);m=next((a for a in o['manifests'] if a['group_id']==i),None)
  if m:M[i]=dict(group_id=i,slot=m['slot'],producer_stage=m['producer_stage'],complete=m['complete'],evidence=m['evidence'],membership_sha256=H(sorted(m['entries'],key=lambda a:a['path'])))
  local[i]=H(dict(basis_version='1.2.0',scope_sha256=scope,group=cfg[i],inventory_sha256=ih[i],manifest=M.get(i)))
 # local target identities must already be populated by adapter from actual observation
 D={k:dp[k] for k in ('scope_id','complete_inbound','complete_outbound','complete_protected')}
 D.update(projects=sorted(dp['projects']),external=sorted([{k:v for k,v in a.items() if k not in ('observed_at','valid_until','evidence')} for a in dp['external']],key=lambda a:a['id']),edges=ed,unresolved=sorted(dp['unresolved']),protected_ids=sorted(d['protected_ids']))
 bs={}
 for i in ids:
  R=reach(i);E=[a for a in ed if a['consumer'] in R or a['target'] in R];ends={k for a in E for k in (a['consumer'],a['target'])}
  bs[i]=H(dict(basis_version='1.2.0',scope_sha256=scope,local=[dict(id=j,local_basis_sha256=local[j]) for j in sorted(R&ids)],edges=E,external=[a for a in D['external'] if a['id'] in R|ends],scope={k:D[k] for k in ('scope_id','projects','complete_inbound','complete_outbound','complete_protected','unresolved','protected_ids')}))
 build=H(dict(basis_version='1.2.0',scope_sha256=scope,declaration_sha256=H(d),groups=[dict(id=i,basis_sha256=bs[i]) for i in sorted(ids)],dependencies=D,execution=o['execution'],successor=o['successor'],history=dict(registry=history(d,o),prior_result=o['prior']['result'] if o['prior'] else None,new_removed_evidence=o['prior']['new_removed_history']['evidence'] if o['prior'] and o['prior']['new_removed_history'] else None)))
 return cfg,ih,local,bs,build,M
