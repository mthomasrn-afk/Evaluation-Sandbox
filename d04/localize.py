#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""DSG-01 D04 read-only deterministic evidence localization.
Input is an authorized D03 allowlisted projection plus exact result/identity anchor.
No case-ID dispatch, candidate execution, correction history retrieval or repair.
"""
import argparse,hashlib,json,stat,sys
from pathlib import Path,PurePosixPath
VERSION='D04-investigation-1.0'
class EvidenceError(Exception):
 def __init__(self,locator,reason):self.locator=locator;self.reason=reason
def canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode('ascii')
def b03canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode('utf-8')
def identity(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def idonly(v):return {k:v[k] for k in ('bytes','sha256')}
def need(v,loc,reason):
 if not v:raise EvidenceError(loc,reason)
def strict(b):
 def pairs(items):
  d={}
  for k,v in items:
   if k in d:raise ValueError('duplicate JSON key')
   d[k]=v
  return d
 def bad(x):raise ValueError('nonstandard JSON number')
 return json.loads(b.decode('utf-8','strict'),object_pairs_hook=pairs,parse_constant=bad)
def safe(root,rel):
 need(type(rel) is str and rel and '\\' not in rel and ':' not in rel,'locator','invalid locator syntax')
 p=PurePosixPath(rel)
 need(not p.is_absolute() and str(p)==rel and all(x not in ('.','..') for x in p.parts),rel,'unsafe logical locator')
 q=root
 for n in p.parts:
  q=q/n
  try:s=q.lstat()
  except OSError:raise EvidenceError(rel,'required evidence file unavailable')
  need(not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0),rel,'link or reparse point')
 need(q.resolve().is_relative_to(root.resolve()) and q.is_file() and q.stat().st_nlink==1,rel,'not a single regular scoped file')
 return q
def checked(root,rel,pin):
 try:b=safe(root,rel).read_bytes()
 except OSError:raise EvidenceError(rel,'unreadable required evidence')
 need(identity(b)==idonly(pin),rel,'exact byte identity mismatch')
 return b
def ptr(path,key):return path+'/'+str(key).replace('~','~0').replace('/','~1')
def at(x,path):
 if path=='':return x
 for p in path.split('/')[1:]:
  k=p.replace('~1','/').replace('~0','~')
  x=x[int(k)] if type(x) is list else x[k]
 return x
def small(v):
 b=canon(v)
 return v if len(b)<=256 else {'omitted_exact_value_identity':identity(b),'type':type(v).__name__}
def diff(a,b,limit=8):
 rows=[];total=0
 def visit(x,y,path):
  nonlocal total
  if type(x)==type(y) and x==y:return
  if type(x) is dict and type(y) is dict:
   for k in sorted(set(x)|set(y)):
    if k not in x or k not in y:
     total+=1
     if len(rows)<limit:rows.append(dict(pointer=ptr(path,k),required=small(x[k]) if k in x else None,observed=small(y[k]) if k in y else None,required_present=k in x,observed_present=k in y))
    else:visit(x[k],y[k],ptr(path,k))
  elif type(x) is list and type(y) is list and len(x)==len(y):
   for i,(u,v) in enumerate(zip(x,y)):visit(u,v,ptr(path,i))
  else:
   total+=1
   if len(rows)<limit:rows.append(dict(pointer=path,required=small(x),observed=small(y),required_present=True,observed_present=True))
 visit(a,b,'');return dict(differences=rows,total=total,truncated=total>limit)
def compare_json(a,b,path):
 try:return diff(strict(a),strict(b))
 except (UnicodeError,ValueError) as e:
  return dict(differences=[],total=None,truncated=False,detail='JSON comparison unavailable',error=type(e).__name__,line=getattr(e,'lineno',None),column=getattr(e,'colno',None),character=getattr(e,'pos',None),locator=path)
def ref(loc,pin):return {'locator':loc,**idonly(pin)}
def hash_object_bytes(v):return identity(canon(v))
def load_evidence(case,anchor):
 pdir=case/'projection';D=anchor['files'];read_count=0
 def get(rel):
  nonlocal read_count
  need(rel in D,rel,'no ordered accepted identity pin');b=checked(case,rel,D[rel]);read_count+=1;return b
 pb=get('projection/projection.json');rb=get('result.json');proof=strict(get('projection/projection-proof.json'));p=strict(pb);r=strict(rb)
 need(p['version']=='D03-projection-1' and r['kind']=='D03-prevention-evidence' and r['version']=='1.0','projection','unsupported D03 contract')
 need(proof['projection']==dict(locator='projection.json',**identity(pb)) and r['projection_identity']==identity(pb),'projection','D03 projection and report pin disagree')
 need((p['case_id'],p['host'])==(r['case_id'],r['host'])==(anchor['case_id'],anchor['host']),'case','scope identity contradiction')
 need(p['runtime']['checkout_commit']==anchor['d03_commit'] and p['runtime']['run_id']==anchor['d03_run'],'runtime','D03 execution lineage mismatch')
 need(r['correction_performed'] is False and r['qualifies'] is False,'result','unexpected repair/qualification')
 need(set(p['artifacts'])<=set('derived/'+x for x in ('LICENSE','app.py','common.py','storage.py','spec.json','plan.json','schema.sql','identity.json'))|{'input/authoritative-spec.json','input/request.json','input/dependency.bin','input/verification-conflict.json','upstream/spec.json'},'artifacts','nonallowlisted artifact')
 blobs={};references={}
 for n,v in p['artifacts'].items():
  need(n==v['locator'],n,'alias points outside declared name');b=get('projection/'+n);need(identity(b)==idonly(v),n,'projected artifact identity contradiction');blobs[n]=b;references[n]=ref(n,v)
 channels={}
 for x in p['process_observations']:
  n=x['channel'];need(n not in channels,n,'duplicate process channel');need(x['actual_receipt'] is True,n,'nonactual receipt')
  need(x['logical_receipt_locator']=='opaque:'+x['original_receipt_identity']['sha256'],n,'receipt identity alias contradiction')
  raw={};alias=[]
  for k,v in sorted(x['raw_aliases'].items()):
   need(k in ('stdin','stdout','stderr'),n,'unexpected stream');path=v['visible']['locator'];need(path=='raw/'+n+'/'+k+'.bin',path,'stream locator contradiction')
   data=get('projection/'+path);need(identity(data)==idonly(v['visible'])==v['original_identity'] and v['logical_original_locator']=='opaque:'+v['original_identity']['sha256'],path,'original alias identity mismatch')
   raw[k]=data;alias.append(dict(stream=k,**ref(path,v['visible'])))
  need('stdout'in raw and 'stderr'in raw,n,'missing required raw stream')
  need((x['process_exit'] is None)==(x['launch_error'] is not None),n,'process exit/launch evidence contradictory')
  subject=None
  if raw['stdout']:
   try:subject=strict(raw['stdout'])
   except (ValueError,UnicodeError):subject=None
  rows=[v for v in r['observations'] if v['kind']=='process' and v['channel']==n];need(len(rows)==1,n,'D03 process observation missing/duplicate')
  row=rows[0]
  need(row['raw_receipt']==x['original_receipt_identity'] and row['argv']==x['argv'] and row['process_exit']==x['process_exit'] and row['launch_error']==x['launch_error'] and row['subject']==subject and row['observed_output_identities']==x['observed_output_identities'],n,'D03 process and raw projection contradiction')
  channels[n]=dict(channel=n,argv=x['argv'],receipt=x['original_receipt_identity'],receipt_locator=x['logical_receipt_locator'],process_exit=x['process_exit'],launch_error=x['launch_error'],subject=subject,raw=raw,aliases=alias,output_identities=x['observed_output_identities'])
 need(len(channels)==len([v for v in r['observations'] if v['kind']=='process']),'process','unbound process report')
 need(set(D)=={'result.json','projection/projection.json','projection/projection-proof.json'}|{'projection/'+n for n in blobs}|{'projection/'+v['locator'] for c in channels.values() for v in c['aliases']},'anchor','extra or missing input pin')
 for u in p['unresolved_evidence']:
  need(u['channel'] not in channels,u['channel'],'evidence simultaneously unresolved and present')
  need(any(f['locator']==u['channel'] and f['expected']==u['identity'] and f['kind']=='UNRESOLVED' for f in r['findings']),u['channel'],'unresolved projection omitted by D03 report')
 for name,c in channels.items():
  if c['launch_error'] is not None:need(any(f['code']=='PROCESS_LAUNCH_ERROR' and f['locator']==name for f in r['findings']),name,'launch error omitted by D03 report')
  elif c['process_exit']!=0:need(any(f['code']=='PROCESS_NONZERO' and f['locator']==name for f in r['findings']),name,'nonzero process exit omitted by D03 report')
 observed_status='BLOCKED' if any(f['kind']=='VIOLATION' for f in r['findings']) else 'INDETERMINATE' if r['findings'] else 'PRECONDITIONS_SATISFIED_WITHIN_OBSERVED_SCOPE'
 need(r['status']==observed_status,'D03 status','status inconsistent with findings')
 return p,r,blobs,references,channels,read_count,identity(rb),identity(pb)
def targeted_plan(parent,pins,source,expected):
 # Exact accepted B03 pure compiler; never execute constructor, app, D03, or repair.
 need(pins['commit']=='71ee31b63177bf04d2ec35e8d7f8e72d2f6a93ff' and pins['tree']=='b32c53f6ca9c455805c6644e0f32281f04079010','B03','unexpected pinned parent')
 for n,v in pins['members'].items():checked(parent,n,v)
 sys.dont_write_bytecode=True;sys.path.insert(0,str(parent))
 try:
  from common import parse,canonical
  from validation import compile_spec
  plan=canonical(compile_spec(parse(source),strict((parent/'contract.schema.json').read_bytes())))
 finally:sys.path.remove(str(parent))
 need(identity(plan)==expected,'derived/plan.json','targeted compiler projection differs from accepted D03 required identity')
 return plan
def report_base(anchor):
 return dict(kind=VERSION,case_id=anchor.get('case_id'),host=anchor.get('host'),input_binding=dict(d03_commit=anchor.get('d03_commit'),d03_run=anchor.get('d03_run'),d03_archive=anchor.get('d03_archive'),anchor_identity=hash_object_bytes(anchor)),status='INSUFFICIENT_EVIDENCE',first_divergence=dict(status='UNKNOWN',locators=[],reason='No verified operation ordering establishes a first divergence.'),root_cause=dict(status='UNKNOWN',reason='Observation identifies local divergence, not origin.'),operations=[],findings=[],relationships=[],artifact_context={},hypotheses=[],unresolved=[],minimum_verification=[],history=dict(status='NO_VERIFIED_APPLICABLE_RECORD_IN_AUTHORIZED_INPUTS',prior_corrections=[],failed_approaches=[],acquisition_status='NOT_PERFORMED',qualification_status='NOT_PERFORMED'),correction_performed=False,qualifies=False)
def localize(case,anchor,parent,pins):
 out=report_base(anchor)
 try:
  p,r,blobs,refs,channels,count,rpin,ppin=load_evidence(case,anchor)
  out['input_binding'].update(d03_result=rpin,d03_projection=ppin,verified_files=count)
  op=p['operation'];out['artifact_context']=dict(parent_required=op['required_parent'],parent_observed=op['observed_parent'],observed_parent_synthetic=op['observed_parent_synthetic'],constructor=op['required_constructor'],dependency_required=op['required_dependency'],dependency_observed=op['observed_dependency'],authoritative_spec=op['required_spec'],operation_identity=op['original_operation_identity'],db_preimage=op['observed_db_preimage'])
  out['operations']=[{k:v for k,v in c.items() if k not in ('raw','output_identities')} for _,c in sorted(channels.items())]
  findings=[];edges=[];questions=[];verification=[];handled=set()
  def q(s):
   if s not in questions:questions.append(s)
  def verify(s):
   if s not in verification:verification.append(s)
  def edge(a,b,kind,evidence):
   edges.append(dict(source=a,target=b,kind=kind,evidence=evidence,causal_origin='UNKNOWN'))
  def add(f,locator=None,evidence=(),detail=None,certainty='ESTABLISHED_DIVERGENCE'):
   i='F'+str(len(findings)+1).zfill(2);row=dict(id=i,code=f['code'],layer=f['layer'],kind=f['kind'],locator=locator or f['locator'],required=small(f['expected']),observed=small(f['observed']),evidence=list(evidence),certainty=certainty,root_cause='UNKNOWN')
   if detail is not None:row['detail']=detail
   findings.append(row);return row
  def observed_hash(loc):return idonly(refs[loc])
  def compare(f,loc):
   need(loc in refs,loc,'finding refers to unavailable byte evidence');need(observed_hash(loc)==f['observed'],loc,'finding contradicts observed bytes')
  rawspec=blobs.get('input/authoritative-spec.json')
  domain=[a for a in r['observations'] if a['kind']=='identity_domains']
  if rawspec:
   need(len(domain)==1 and domain[0]['raw_spec']==identity(rawspec)==op['required_spec'],'input/authoritative-spec.json','authoritative identity domains inconsistent')
  for f in r['findings']:
   code,loc,layer=f['code'],f['locator'],f['layer'];evidence=[];detail=None;where=loc;certainty='ESTABLISHED_DIVERGENCE' if f['kind']=='VIOLATION' else 'UNRESOLVED'
   if code=='DERIVED_IDENTITY_MISMATCH':
    compare(f,loc);need(len(domain)==1 and domain[0]['derived_expected'][loc.split('/',1)[1]]==f['expected'],loc,'required derived identity contradicts D03 domain')
    evidence=[refs[loc],refs['input/authoritative-spec.json']]
    expected=None
    if loc.endswith('/plan.json'):
     try:expected=targeted_plan(parent,pins,rawspec,f['expected'])
     except (EvidenceError,ValueError,KeyError,TypeError):q('Exact accepted plan projection unavailable; preserve file-level divergence.')
    elif loc.endswith('/spec.json'):
     try:expected=b03canon(strict(rawspec))
     except (ValueError,UnicodeError):pass
    elif loc.endswith('/identity.json'):
     try:expected=b03canon({'contract_version':'0.1.0','spec_sha256':domain[0]['canonical_spec']['sha256'],'storage_identity':domain[0]['storage_identity'],'application':strict(rawspec)['application']})
     except (ValueError,KeyError):pass
    if expected is not None and identity(expected)==f['expected']:
     detail=compare_json(expected,blobs[loc],loc)
     actual=blobs[loc]
     if len(actual)==len(expected):
      offsets=[i for i,(u,v) in enumerate(zip(expected,actual)) if u!=v]
      detail['byte_comparison']=dict(equal_length=True,total_different_bytes=len(offsets),offsets=[dict(offset=i,required=expected[i],observed=actual[i]) for i in offsets[:8]],truncated=len(offsets)>8)
     if detail['total']==1:where=loc+'#'+detail['differences'][0]['pointer']
     elif detail.get('byte_comparison',{}).get('total_different_bytes')==1:where=loc+'@byte:'+str(detail['byte_comparison']['offsets'][0]['offset'])
     if loc.endswith('/plan.json'):detail['basis']='targeted pure B03 compiler projection matched accepted required digest'
    elif expected is not None:q('Structural comparison cannot be admitted: reconstructed required digest does not match D03.')
    verify('Compare independently pinned authoritative bytes and derived member identity; if needed inspect only localized JSON pointers. No regeneration authorized.')
   elif code=='UPSTREAM_IDENTITY_DIVERGENCE':
    need(loc in blobs,loc,'missing upstream evidence');need(f['expected']==domain[0]['canonical_spec'],loc,'upstream expected domain conflict')
    a=b03canon(strict(rawspec));b=b03canon(strict(blobs[loc]));need(identity(a)==f['expected'] and identity(b)==f['observed'],loc,'upstream comparison conflict')
    detail=diff(strict(rawspec),strict(blobs[loc]));where=loc+'#'+detail['differences'][0]['pointer'] if detail['total']==1 else loc
    evidence=[refs[loc],refs['input/authoritative-spec.json']];verify('Read producer receipt for upstream spec and compare authorized input-to-output derivation.')
   elif loc.startswith('/input/') and layer=='SUBJECT':
    a=strict(blobs['input/request.json'])
    if code=='REQUIRED_FIELD_MISSING':
     try:at(a,loc)
     except (KeyError,IndexError):actual=None
     else:raise EvidenceError(loc,'claimed missing operand is present')
    else:
     actual=at(a,loc)
     if code=='UNKNOWN_OR_PROTECTED_INPUT':need(f['observed']==actual,loc,'unknown input observation conflict')
     else:need(type(f['observed']) is dict and f['observed']['value']==actual and f['observed']['type']==type(actual).__name__,loc,'typed observation contradicts request')
    where='input/request.json#'+loc;evidence=[refs['input/request.json']]
    q('Why was a value of the observed type supplied? No origin evidence establishes cause.')
    verify('Check the named operand against the pinned B03 declaration; use exact typed raw request and refusal receipt.')
   elif code in ('PROCESS_NONZERO','SUBJECT_REFUSED','PROCESS_LAUNCH_ERROR','PROCESS_SUBJECT_CONTRADICTION','SUBJECT_OUTCOME_UNKNOWN','SUBJECT_STDOUT_UNPARSEABLE'):
    need(loc.split('/')[0] in channels,loc,'claimed failure has no actual process receipt');c=channels[loc.split('/')[0]]
    evidence=[ref(c['receipt_locator'],c['receipt']),*c['aliases']]
    if code=='PROCESS_NONZERO':need(f['observed']==c['process_exit'] and c['process_exit'] not in (0,None),loc,'exit observation mismatch')
    if code=='SUBJECT_REFUSED':need(f['observed']==c['subject'] and c['subject']['outcome']=='REFUSED',loc,'subject refusal mismatch')
    if code=='PROCESS_LAUNCH_ERROR':
     need(f['observed']==c['launch_error'] and c['process_exit'] is None and c['subject'] is None,loc,'launch evidence conflict')
     where=c['argv'][0];verify('Verify required executable locator, launch preconditions and independent harness receipt; no subject run established.')
    else:verify('Correlate literal process status and subject envelope; do not treat refusal as process success.')
   elif code=='DEPENDENCY_IDENTITY_MISMATCH':
    compare(f,loc);need(op['required_dependency']==f['expected'] and op['observed_dependency']==f['observed'],loc,'dependency pin conflict');evidence=[refs[loc]];verify('Validate actual dependency readback against declared lock; obtain provenance for source of wrong bytes.')
   elif code=='PARENT_IDENTITY_MISMATCH':
    need(op['observed_parent']==f['observed'] and op['required_parent']==f['expected'],loc,'parent observation conflict')
    evidence=[ref('opaque:operation',op['original_operation_identity'])]
    if op['observed_parent_synthetic']:detail={'scope':'synthetic parent evidence declaration, not actual alternate Git checkout','evidence_identity':op['parent_identity_evidence']}
    verify('Verify authority parent identity and exact current source provenance; distinguish synthetic declaration from actual checkout.')
   elif code=='WRITE_SCOPE_CONFLICT':
    need(op['requested_out']==f['observed'] and op['permitted_write_root']==f['expected'],loc,'write scope observation conflict')
    evidence=[ref('opaque:operation',op['original_operation_identity'])];detail={'effect':'no attempted unauthorized write established; requested lexical target only'};verify('Validate requested target under exact authorized scope and independent native containment; do not execute it.')
   elif code=='CONTRADICTORY_VERIFICATION_REQUIREMENT':
    actual=strict(blobs[loc])['literal_claims'];need(actual==f['observed'] and len({canon(x['value']) for x in actual})>1,loc,'verification claims conflict not established')
    evidence=[refs[loc]];detail=dict(candidate_requirements=[f'{loc}#/literal_claims/{i}/value' for i in range(len(actual))]);verify('Independent authority adjudicates conflicting literal claims; do not change tests or choose one silently.')
   elif code=='VERIFICATION_CONTROL_MISMATCH':
    c=p['synthetic_verification_control'];need(c['observed_value']==f['observed'] and c['required_value']==f['expected'],loc,'postcheck control contradiction')
    evidence=[ref('opaque:synthetic-control',c['source_identity'])];detail={'status':'DECLARED_CONTROL_CONFLICT','actual_postcheck_executed':False};verify('Bind actual independent postcheck result if later authorized; synthetic control is not failed correction evidence.')
   elif f['kind']=='UNRESOLVED' or layer=='EVIDENCE':
    unresolved=[x for x in p['unresolved_evidence'] if x['channel']==loc]
    if unresolved:need(any(x['identity']==f['expected'] for x in unresolved),loc,'unresolved receipt identity conflict');evidence=[ref('opaque:required-unavailable',f['expected'])]
    certainty='UNRESOLVED';q('Cannot establish first failure from missing or contradictory evidence; distinguish absent receipt from failed subject.');verify('Obtain exact required evidence identity from independently authorized custody, or document unavailable.')
   else:
    certainty='BOUNDED_D03_FINDING';q('No precise D04 refinement rule for this disclosed evidence shape.');verify('Independently inspect bounded logical locator and D03 report pin.')
   add(f,where,evidence,detail,certainty)
  # Explicit supported partial-order edges; never infer chronology from finding array order.
  typed=[x for x in findings if x['locator'].startswith('input/request.json#/input/')]
  for x in typed:
   for name,c in channels.items():
    if c['raw'].get('stdin') is not None and c['raw']['stdin']==blobs['input/request.json'] and isinstance(c['subject'],dict) and c['subject'].get('outcome')=='REFUSED' and c['subject'].get('reason')==x['code']:
     subs=[y for y in findings if y['code']=='SUBJECT_REFUSED' and y['locator']==name];procs=[y for y in findings if y['code']=='PROCESS_NONZERO' and y['locator']==name]
     for y in subs+procs:edge(x['id'],y['id'],'BOUND_TYPED_OPERAND_AND_REFUSAL', [refs['input/request.json'],ref(c['receipt_locator'],c['receipt']),*c['aliases']])
  upstream=[x for x in findings if x['code']=='UPSTREAM_IDENTITY_DIVERGENCE']
  derived=[x for x in findings if x['code']=='DERIVED_IDENTITY_MISMATCH']
  for x in upstream:
   for _,c in channels.items():
    arg=c['argv'];outs=c['output_identities']
    # Only actual receipt with explicit input locator, verified output pins AND D03 in-memory projection correspondence.
    if not (isinstance(outs,dict) and '--spec'in arg and arg[arg.index('--spec')+1]=='upstream/spec.json' and c['process_exit']==0 and isinstance(c['subject'],dict) and c['subject'].get('outcome')=='SUCCESS'):continue
    actual={k.split('/',1)[1]:idonly(v) for k,v in refs.items() if k.startswith('derived/')}
    comparison=[v for v in r['observations'] if v['kind']=='upstream_projection_comparison']
    if outs==actual and len(comparison)==1 and comparison[0]['observed_downstream_matches_upstream_projection'] is True:
     for y in derived:edge(x['id'],y['id'],'RECEIPTED_UPSTREAM_INPUT_TO_OBSERVED_OUTPUT',[refs['upstream/spec.json'],ref(c['receipt_locator'],c['receipt']),refs[y['locator'].split('#')[0].split('@byte:')[0]]])
    else:q('Downstream attribution unproved: receipt output identity or projection correspondence incomplete.')
  # A valid local boundary observation, not proof of causal origin. Independent unresolved finding prevents total ordering.
  established=[x for x in findings if x['certainty']=='ESTABLISHED_DIVERGENCE'];incoming={e['target'] for e in edges};first=[x for x in established if x['id'] not in incoming]
  if any(x['certainty']!='ESTABLISHED_DIVERGENCE' for x in findings):
   state='UNKNOWN' if not first else 'BOUNDED_CANDIDATES'
  elif len(first)==1:state='FIRST_OBSERVED_BOUNDARY'
  elif len(first)>1:state='BOUNDED_CANDIDATES'
  else:state='NOT_APPLICABLE'
  locators=[x['locator'] for x in first]
  # Distinct direct divergences without edges cannot be chronologically ranked.
  out.update(status='LOCALIZED_BOUNDED' if established else 'INSUFFICIENT_EVIDENCE' if findings else 'NO_DIVERGENCE_OBSERVED',first_divergence=dict(status=state,locators=locators,reason='Minimal proven divergences under admitted partial-order relationships; not first historical cause.' if first else 'No proven divergence on available evidence.'),findings=findings,relationships=edges,unresolved=questions,minimum_verification=verification,hypotheses=[])
  if not findings:out['root_cause']['reason']='No violation observed in supplied D03 scope; not operational clearance.'
  elif derived and not upstream:out['hypotheses']=[dict(status='UNPROVEN',description='Derived bytes may have changed after generation or originate from a different input; exact write/reconstruction history is needed.')]
  return out
 except EvidenceError as e:
  b=report_base(anchor);b['unresolved']=[{'locator':e.locator,'reason':e.reason}];b['minimum_verification']=['Restore exact authorized evidence or independently adjudicate contradiction; do not infer subject outcome.'];return b
 except (KeyError,TypeError,ValueError,IndexError,AttributeError,UnicodeError,OSError) as e:
  b=report_base(anchor);b['unresolved']=[{'locator':'D03 evidence','reason':'invalid or incomplete evidence shape: '+type(e).__name__}];b['minimum_verification']=['Validate original contract and byte bindings before localization.'];return b
def main():
 p=argparse.ArgumentParser();p.add_argument('--case',type=Path,required=True);p.add_argument('--anchor',type=Path,required=True);p.add_argument('--parent',type=Path,required=True);p.add_argument('--parent-pins',type=Path,required=True);a=p.parse_args()
 try:anchor=strict(a.anchor.read_bytes());pins=strict(a.parent_pins.read_bytes());r=localize(a.case.resolve(),anchor,a.parent.resolve(),pins);sys.stdout.buffer.write(canon(r));return 0
 except Exception as e:sys.stdout.buffer.write(canon({'kind':'D04-tool-failure','status':'INSUFFICIENT_EVIDENCE','reason':type(e).__name__,'root_cause':'UNKNOWN','correction_performed':False}));return 2
if __name__=='__main__':sys.exit(main())
