#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only D03 prevention + investigation evidence. No correction dispatcher."""
import argparse,json,sys
from pathlib import Path,PurePosixPath
from projection import canon,ident,safe,read
EXPECTED={'version','case_id','host','runtime','operation','artifacts','derived_membership','process_observations','unresolved_evidence','synthetic_verification_control','privacy_scope'}
def evaluate(root,parent,pins):
 # Only verified accepted parent source; read-only validator and deterministic derivation.
 p=read(root/'projection.json');assert set(p)==EXPECTED and p['version']=='D03-projection-1'
 notes=[];observations=[]
 def finding(code,layer,path,expected,actual,kind='VIOLATION',relation=None):
  notes.append(dict(code=code,layer=layer,locator=path,expected=expected,observed=actual,kind=kind,relationship=relation,root_cause='UNKNOWN'))
 def get(alias):
  v=p['artifacts'].get(alias)
  if not v:finding('ARTIFACT_MISSING','EVIDENCE',alias,'allowlisted current artifact',None,'UNRESOLVED');return None
  try:
   assert v['locator']==alias
   b=safe(root,v['locator']).read_bytes()
  except (OSError,AssertionError,ValueError):finding('ARTIFACT_UNAVAILABLE','EVIDENCE',alias,v,None,'UNRESOLVED');return None
  if ident(b)!={k:v[k] for k in ('bytes','sha256')}:finding('ARTIFACT_PIN_MISMATCH','EVIDENCE',alias,v,ident(b));return None
  return b
 for n,v in pins['members'].items():
  try:b=safe(parent,n).read_bytes()
  except (OSError,AssertionError,ValueError):finding('PARENT_SOURCE_MISSING','PARENT',n,v,None,'UNRESOLVED');continue
  if ident(b)!=v:finding('PARENT_SOURCE_MISMATCH','PARENT',n,v,ident(b))
 if notes:return report(p,notes,observations)
 sys.dont_write_bytecode=True
 sys.path.insert(0,str(parent))
 from common import canonical,parse,check,Refusal,digest
 from validation import compile_spec
 from storage import ddl,storage_id
 op=p['operation']
 if op['required_parent']!={'commit':pins['commit'],'tree':pins['tree']} or op['observed_parent']!=op['required_parent']:finding('PARENT_IDENTITY_MISMATCH','PRECONDITION','operation/observed_parent',op['required_parent'],op['observed_parent'])
 dep=get('input/dependency.bin')
 if dep is not None:
  if ident(dep)!=op['observed_dependency']:finding('DEPENDENCY_READBACK_CONFLICT','EVIDENCE','input/dependency.bin',op['observed_dependency'],ident(dep))
  if ident(dep)!=op['required_dependency']:finding('DEPENDENCY_IDENTITY_MISMATCH','PRECONDITION','input/dependency.bin',op['required_dependency'],ident(dep))
 if op['required_db_preimage']!=op['observed_db_preimage']:finding('DB_PREIMAGE_IDENTITY_MISMATCH','PRECONDITION','operation/observed_db_preimage',op['required_db_preimage'],op['observed_db_preimage'])
 if op['required_constructor']!=pins['members']['construct.py']:finding('CONSTRUCTOR_IDENTITY_MISMATCH','PRECONDITION','operation/required_constructor',pins['members']['construct.py'],op['required_constructor'])
 reqout=op['requested_out'];allowed=PurePosixPath(op['permitted_write_root']);target=PurePosixPath(reqout)
 if target.is_absolute() or '..' in target.parts or '\\' in reqout or ':' in reqout or not target.is_relative_to(allowed):
  finding('WRITE_SCOPE_CONFLICT','PRECONDITION','operation/requested_out',str(allowed),reqout)
 sp=get('input/authoritative-spec.json');spec=None;plan=None
 def derive(s,pl):
  return {**{n:ident((parent/n).read_bytes()) for n in ('app.py','common.py','storage.py','LICENSE')},'spec.json':ident(canonical(s)),'plan.json':ident(canonical(pl)),'schema.sql':ident((";\n".join(ddl(s).values())+";\n").encode()),'identity.json':ident(canonical({'contract_version':'0.1.0','spec_sha256':digest(canonical(s)),'storage_identity':storage_id(s),'application':s['application']}))}
 if sp is not None:
  if ident(sp)!=op['required_spec']:finding('SPEC_IDENTITY_MISMATCH','PRECONDITION','input/authoritative-spec.json',op['required_spec'],ident(sp))
  try:spec=parse(sp);plan=compile_spec(spec,json.loads((parent/'contract.schema.json').read_bytes()))
  except (Refusal,KeyError,ValueError,TypeError,IndexError,AttributeError) as e:finding('SPEC_VALIDATION_REFUSAL','SUBJECT','input/authoritative-spec.json','accepted B03 schema/compiler',str(e));spec=None;plan=None
 request=get('input/request.json')
 if request is not None and plan is not None:
  try:
   r=parse(request,'INVALID_REQUEST')
   if type(r) is not dict or set(r)!={'operation','input'} or type(r['operation']) is not str or type(r['input']) is not dict:raise Refusal('INVALID_REQUEST')
   name=r['operation'];actual=r['input'];ops=plan['operations']
   if name not in ops:raise Refusal('UNKNOWN_OPERATION')
   q=ops[name];fields=q['inputs']
   for k in sorted(set(actual)-set(fields)):finding('UNKNOWN_OR_PROTECTED_INPUT','SUBJECT','/input/'+k,'declared operand',actual[k])
   for k in q['input_order']:
    if k not in actual and k not in q['optional']:finding('REQUIRED_FIELD_MISSING','SUBJECT','/input/'+k,fields[k],None)
    elif k in actual:
     try:check(actual[k],fields[k])
     except Refusal as e:finding(str(e),'SUBJECT','/input/'+k,fields[k],{'type':type(actual[k]).__name__,'value':actual[k]})
  except (Refusal,KeyError,TypeError) as e:finding('REQUEST_VALIDATION_REFUSAL','SUBJECT','input/request.json','strict declared operation envelope',str(e))
 derived={}
 if spec is not None:
  expected=derive(spec,plan)
  members=p['derived_membership'];actual_names=[x['name'] for x in members]
  if set(actual_names)!=set(expected) or len(actual_names)!=len(set(actual_names)) or any(x['kind']!='FILE' for x in members):finding('DERIVED_MEMBERSHIP_CONFLICT','DERIVED','derived/',sorted(expected),members)
  for n,v in sorted(expected.items()):
   b=get('derived/'+n)
   if b is None:continue
   actual=ident(b);derived[n]=actual
   if actual!=v:finding('DERIVED_IDENTITY_MISMATCH','DERIVED','derived/'+n,v,actual,relation='authoritative-spec -> B03 deterministic output')
  observations.append(dict(kind='identity_domains',raw_spec=ident(sp),canonical_spec=ident(canonical(spec)),storage_identity=storage_id(spec),derived_expected=expected,derived_observed=derived))
 if 'upstream/spec.json' in p['artifacts'] and spec is not None:
  b=get('upstream/spec.json')
  if b:
   try:u=parse(b);up=compile_spec(u,json.loads((parent/'contract.schema.json').read_bytes()));ud=derive(u,up)
   except (Refusal,KeyError,ValueError,TypeError,IndexError,AttributeError):finding('UPSTREAM_VALIDATION_UNRESOLVED','EVIDENCE','upstream/spec.json',None,None,'UNRESOLVED')
   else:
    if canonical(u)!=canonical(spec):
     finding('UPSTREAM_IDENTITY_DIVERGENCE','DERIVED','upstream/spec.json',ident(canonical(spec)),ident(canonical(u)),relation='observed upstream differs from authoritative specification')
     observations.append(dict(kind='upstream_projection_comparison',observed_downstream_matches_upstream_projection=ud==derived,causal_proof='identity correspondence only; independently observed operation linkage separate'))
 for a in p['unresolved_evidence']:finding(a['kind'],'EVIDENCE',a['channel'],a['identity'],None,'UNRESOLVED')
 rows=p['process_observations']
 if not any(a['channel']=='construction' for a in rows) and not p['unresolved_evidence']:finding('CONSTRUCTION_RECEIPT_REQUIRED','EVIDENCE','construction',None,None,'UNRESOLVED')
 for r in rows:
  raw={}
  for k,pin in r['raw_aliases'].items():
   try:b=safe(root,pin['visible']['locator']).read_bytes();assert ident(b)=={q:pin['visible'][q] for q in ('bytes','sha256')}==pin['original_identity'];raw[k]=b
   except (OSError,AssertionError,ValueError):finding('RAW_ALIAS_CONFLICT','EVIDENCE',r['channel']+'/'+k,pin['original_identity'],None)
  for channel in ('stdout','stderr'):
   if channel not in raw:finding('RAW_CHANNEL_REQUIRED','EVIDENCE',r['channel']+'/'+channel,None,None,'UNRESOLVED')
  subject=None
  try:
   if raw.get('stdout'):subject=parse(raw['stdout'],'INVALID_REQUEST')
  except (ValueError,UnicodeError,Refusal):finding('SUBJECT_STDOUT_UNPARSEABLE','EVIDENCE',r['channel']+'/stdout','structured B03 result',None,'UNRESOLVED')
  observations.append(dict(kind='process',channel=r['channel'],raw_receipt=r['original_receipt_identity'],argv=r['argv'],process_exit=r['process_exit'],launch_error=r['launch_error'],subject=subject,observed_output_identities=r.get('observed_output_identities'),observed_output_matches_current=(r['observed_output_identities']==derived) if r.get('observed_output_identities') is not None else None))
  if r['launch_error']:finding('PROCESS_LAUNCH_ERROR','HARNESS',r['channel'],None,r['launch_error'])
  elif r['process_exit']!=0: finding('PROCESS_NONZERO','PROCESS',r['channel'],0,r['process_exit'])
  if subject is not None:
   if type(subject) is not dict or subject.get('outcome') not in ('SUCCESS','REFUSED'):finding('SUBJECT_OUTCOME_UNKNOWN','EVIDENCE',r['channel'],None,subject,'UNRESOLVED')
   elif subject['outcome']=='REFUSED':finding('SUBJECT_REFUSED','SUBJECT',r['channel'],None,subject)
   if isinstance(subject,dict) and ((r['process_exit']==0 and subject.get('outcome')!='SUCCESS') or (r['process_exit']!=0 and subject.get('outcome')=='SUCCESS')):finding('PROCESS_SUBJECT_CONTRADICTION','EVIDENCE',r['channel'],r['process_exit'],subject)
 if 'input/verification-conflict.json' in p['artifacts']:
  b=get('input/verification-conflict.json')
  if b:
   q=json.loads(b);claims=q['literal_claims']
   if len({canon(x['value']) for x in claims})!=1:finding('CONTRADICTORY_VERIFICATION_REQUIREMENT','CONTRACT','input/verification-conflict.json',None,claims)
 if p['synthetic_verification_control']:
  q=p['synthetic_verification_control']
  if q['required_value']!=q['observed_value']:finding('VERIFICATION_CONTROL_MISMATCH','CONTRACT','synthetic_verification_control',q['required_value'],q['observed_value'],relation='declared independent postcheck control; no regeneration or actual postcheck performed')
 return report(p,notes,observations)
def report(p,notes,obs):
 return dict(kind='D03-prevention-evidence',version='1.0',case_id=p['case_id'],host=p['host'],status='BLOCKED' if any(x['kind']=='VIOLATION' for x in notes) else 'INDETERMINATE' if notes else 'PRECONDITIONS_SATISFIED_WITHIN_OBSERVED_SCOPE',findings=sorted(notes,key=lambda x:(x['layer'],x['code'],x['locator'])),observations=obs,first_proven_failure='UNKNOWN: no causal ordering established; literal process failures and violated requirements retained separately',root_cause='UNKNOWN',correction_performed=False,qualifies=False,reproduction='replay exact projected input and independently observed raw evidence through accepted B03 validator; do not execute repair',d04_question='localize first proven divergence using actual operation relationships; distinguish subject/harness/contract/evidence; unknown if insufficient')
def main():
 p=argparse.ArgumentParser();p.add_argument('--projection',type=Path,required=True);p.add_argument('--parent',type=Path,required=True);p.add_argument('--parent-pins',type=Path,required=True);a=p.parse_args()
 try:
  root=a.projection.resolve();pr=ident((root/'projection.json').read_bytes());assert read(root/'projection-proof.json')['projection']=={'locator':'projection.json',**pr}
  r=evaluate(root,a.parent.resolve(),read(a.parent_pins));r['projection_identity']=pr;sys.stdout.buffer.write(canon(r));return 0
 except Exception as e:sys.stdout.buffer.write(canon(dict(kind='D03-tool-failure',status='INDETERMINATE',reason=type(e).__name__,correction_performed=False)));return 2
if __name__=='__main__':raise SystemExit(main())
