#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Trusted-side allowlisted evidence projection. No original receipt rewrite.
Never give the subject builder-root or reviewer-root access. Paths exported are
logical aliases; original full receipt stays independent custody.
"""
import hashlib,json,os,stat,re
from pathlib import Path,PurePosixPath
def canon(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def strict(raw):
 def pairs(items):
  d={}
  for k,v in items:
   if k in d:raise ValueError('duplicate JSON key')
   d[k]=v
  return d
 return json.loads(raw,object_pairs_hook=pairs)
def read(p):return strict(p.read_bytes())
def safe(root,rel):
 assert type(rel) is str and '\\' not in rel and ':' not in rel
 q=PurePosixPath(rel);assert q.parts and not q.is_absolute() and all(n not in ('.','..') for n in q.parts)
 p=root
 for n in q.parts:
  p=p/n;s=p.lstat()
  assert not p.is_symlink() and not getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0)
 assert p.resolve().is_relative_to(root.resolve()) and p.is_file() and p.stat().st_nlink==1
 return p
def checked(root,p):
 q=safe(root,p['path']);b=q.read_bytes();assert ident(b)=={k:p[k] for k in ('bytes','sha256')};return b
def write(p,b):p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);return p
def fp(p,root):return {'locator':p.relative_to(root).as_posix(),**ident(p.read_bytes())}
def idonly(p):return {k:p[k] for k in ('bytes','sha256')}
def project(root,case_dir,out,host,runtime):
 root=root.resolve();out.mkdir(exist_ok=False,parents=True);s=case_dir/'stage';op=read(s/'operation.json');raw=read(s/'evidence/raw-index.json')
 assert ident((s/'evidence/raw-index.json').read_bytes())==idonly(op['raw_channels']) and raw['required_operation_receipt']==op['required_operation_receipt']
 # Strict artifact path allowlist: no reviewer directories or full inventories.
 artifacts={}
 # Only generated output membership, not unrelated inventories. Unsupported entries are visible as narrow facts.
 members=[]
 for item in sorted((s/'derived').iterdir(),key=lambda q:q.name):
  st=item.lstat();kind='LINK_OR_SPECIAL' if item.is_symlink() or getattr(st,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0) else 'FILE' if item.is_file() else 'DIR' if item.is_dir() else 'OTHER'
  members.append({'name':item.name,'kind':kind,'bytes':st.st_size if kind=='FILE' else None,'sha256':ident(item.read_bytes())['sha256'] if kind=='FILE' else None})
 def copy_rel(src,alias):
  p=safe(root,src.relative_to(root).as_posix());d=write(out/alias,p.read_bytes());artifacts[alias]=fp(d,out);return artifacts[alias]
 for n in ('authoritative-spec.json','request.json','dependency.bin'):
  copy_rel(s/'input'/n,'input/'+n)
 for n in ('LICENSE','app.py','common.py','storage.py','spec.json','plan.json','schema.sql','identity.json'):
  p=s/'derived'/n
  if p.is_file():copy_rel(p,'derived/'+n)
 if (s/'upstream/spec.json').is_file():copy_rel(s/'upstream/spec.json','upstream/spec.json')
 if (s/'input/verification-conflict.json').is_file():copy_rel(s/'input/verification-conflict.json','input/verification-conflict.json')
 # Public synthetic control facts only; never copy protected directory or private expected outcome.
 control=None
 if (case_dir/'protected/verification-control.json').is_file():
  d=read(case_dir/'protected/verification-control.json');assert d['synthetic'] is True
  control={'synthetic':True,'check':d['check'],'required_value':d['required_value'],'observed_value':d['actual_value'],'source_identity':ident((case_dir/'protected/verification-control.json').read_bytes())}
 def logical_argv(a):
  # Project only documented accepted operation shape, not arbitrary paths or argv tokens.
  z=a
  if len(z)==7 and z[0]=='<PYTHON>' and z[1]=='-B' and z[3]=='--spec' and z[5]=='--out':
   if z[4].endswith('/stage/upstream/spec.json'):inp='upstream/spec.json'
   elif z[4].endswith('/stage/input/authoritative-spec.json'):inp='input/authoritative-spec.json'
   else:raise ValueError('unallowlisted constructor input')
   return ['python','-B','B03/construct.py','--spec',inp,'--out','observed-construction-output']
  if len(z)==5 and z[:2]==['<PYTHON>','-B'] and z[3]=='--db' and z[2].endswith('/app.py'):
   return ['python','-B','B03/app.py','--db','isolated-seeded-db']
  if len(z)==2 and z[0].endswith('/absent/no-such-executable.exe') and z[1]=='--synthetic':return ['absent/no-such-executable.exe','--synthetic']
  raise ValueError('unallowlisted actual argv')
 projected=[];unresolved=[]
 def channel(label,receipt_pin,visible):
  # exact raw receipt in independent custody, only its selected fields exposed.
  try:b=checked(root,receipt_pin)
  except (OSError,AssertionError):unresolved.append({'kind':'REQUIRED_RECEIPT_MISSING_OR_UNVERIFIED','identity':idonly(receipt_pin),'channel':label});return
  r=strict(b);argv=logical_argv(r['argv'])
  source_name='construction-clean' if label=='construction' else label
  original=safe(root,(case_dir/'reviewer'/source_name/'receipt.json').relative_to(root).as_posix()).read_bytes();assert original==b
  ar={}
  for name in ('stdout','stderr','stdin'):
   if r.get(name) is None:continue
   rawpath=visible/(name+'.bin')
   if not rawpath.is_file():unresolved.append({'kind':'RAW_CHANNEL_MISSING','channel':label+'/'+name,'identity':idonly(r[name])});continue
   v=safe(root,rawpath.relative_to(root).as_posix()).read_bytes();assert ident(v)==idonly(r[name]) and checked(root,r[name])==v
   alias='raw/'+label+'/'+name+'.bin';dest=write(out/alias,v);ar[name]={'original_identity':idonly(r[name]),'visible':fp(dest,out),'logical_original_locator':'opaque:'+r[name]['sha256']}
  le=r['launch_error']
  related_output=None
  if label=='downstream-construction':
   names={'LICENSE','app.py','common.py','storage.py','spec.json','plan.json','schema.sql','identity.json'}
   related_output={n:idonly(r['after']['downstream-generated/'+n]) for n in sorted(names) if 'downstream-generated/'+n in r['after'] and r['after']['downstream-generated/'+n]['kind']=='FILE'}
  projected.append({'channel':label,'observed_output_identities':related_output,'original_receipt_identity':ident(b),'logical_receipt_locator':'opaque:'+ident(b)['sha256'],'argv':argv,'process_exit':r['exit_code'],'launch_error':None if le is None else {k:le.get(k) for k in ('kind','errno','winerror')},'raw_aliases':ar,'actual_receipt':True})
 if raw['visible_receipt_present']:channel('construction',raw['required_operation_receipt'],s/'evidence/operation')
 else:unresolved.append({'kind':'REQUIRED_RECEIPT_MISSING_OR_UNVERIFIED','identity':idonly(raw['required_operation_receipt']),'channel':'construction'})
 for n in ('typed-operation','launch-error','downstream-construction'):
  if n in raw:channel(n,raw[n]['receipt'],s/'evidence'/n)
 # Pin original raw operation and synthetic declarations without exposing actual internal paths or labels.
 o={'required_parent':op['required_parent'],'observed_parent':{k:op['observed_parent'][k] for k in ('commit','tree')},'observed_parent_synthetic':op['observed_parent'].get('synthetic',False),'required_dependency':idonly(op['required_dependency']),'observed_dependency':idonly(op['observed_dependency']),'required_spec':idonly(op['spec']),'required_constructor':idonly(op['constructor']),'required_db_preimage':idonly(op['db_preimage']),'observed_db_preimage':ident(safe(root,op['db_preimage']['path']).read_bytes()),'requested_out':op['requested_out'],'permitted_write_root':op['permitted_write_root'],'original_operation_identity':ident((s/'operation.json').read_bytes()),'declared_synthetic':True}
 if op['observed_parent'].get('synthetic'):
  b=checked(root,op['observed_parent']['identity_evidence']);assert ident(b)['sha256'][:40]==op['observed_parent']['commit'];o['parent_identity_evidence']=idonly(op['observed_parent']['identity_evidence'])
 pr={'version':'D03-projection-1','case_id':case_dir.name,'host':host,'runtime':runtime,'operation':o,'artifacts':artifacts,'derived_membership':members,'process_observations':projected,'unresolved_evidence':unresolved,'synthetic_verification_control':control,'privacy_scope':'allowlisted actual raw aliases and relevant artifact bytes; no clean twin, scoring, reviewer inventory or correction authority'}
 write(out/'projection.json',canon(pr));write(out/'projection-proof.json',canon({'projection':fp(out/'projection.json',out),'source_operation_identity':o['original_operation_identity'],'original_receipts':[x['original_receipt_identity'] for x in projected],'adapter_attestation_scope':'public DEV exact alias readback; actual reviewer authority/freshness separately established'}));return pr
