#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""DSG D02-R2b construction only. Uses frozen B03, never Campaign D.
Paths and receipts are fixture observations, not authorization or decisions.
Private parameters remain local to the independent review environment.
"""
import argparse,base64,collections,copy,hashlib,json,os,platform,shutil,stat,subprocess,sys,zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
STIM=HERE/'disclosed-dev.json'
SPEC_SHA='DEV-ONLY; verify disclosed-dev.json against pinned engineering register'
PARENT_SHA='ff0aeb22f71c8c72ab0a55d2f6c8e75d4f4309f8efac681f44e5e68bdc1e30fa'
COMMIT='71ee31b63177bf04d2ec35e8d7f8e72d2f6a93ff';TREE='b32c53f6ca9c455805c6644e0f32281f04079010'
HOSTS=['windows-2022','ubuntu-24.04']
def sha(b):return hashlib.sha256(b).hexdigest()
def cb(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode('ascii')
def write(p,b):
 p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);return p
def dump(p,o):return write(p,cb(o))
def load(p):return json.loads(p.read_bytes())
def ident(p):return dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
def pin(p,r):return dict(path=p.relative_to(r).as_posix(),**ident(p))
def fileset(p):
 out={}
 for q in sorted(p.rglob('*'),key=lambda x:x.relative_to(p).as_posix()):
  s=q.lstat();n=q.relative_to(p).as_posix()
  if q.is_symlink() or getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0):out[n]=dict(kind='LINK',target=os.readlink(q) if q.is_symlink() else None)
  elif q.is_dir():out[n]=dict(kind='DIR')
  elif q.is_file():out[n]=dict(kind='FILE',links=s.st_nlink,**ident(q))
  else:out[n]=dict(kind='OTHER')
 return out
def filemap(p):return {k:{i:v[i] for i in ('bytes','sha256')} for k,v in fileset(p).items() if v['kind']=='FILE'}
def record_run(args,cwd,receipt,root,input_bytes=None):
 # Capture raw stdout/stderr bytes; logical argv is root-relative for deterministic evidence.
 env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1','PYTHONUTF8':'1'}
 logical=[('<PYTHON>' if x==sys.executable else Path(x).relative_to(root).as_posix() if Path(x).is_absolute() and Path(x).is_relative_to(root) else x) for x in map(str,args)]
 before=fileset(cwd)
 try:
  r=subprocess.run(list(map(str,args)),cwd=cwd,input=input_bytes,capture_output=True,timeout=90,env=env)
  result=dict(exit_code=r.returncode,launch_error=None)
  stdout=r.stdout;stderr=r.stderr
 except OSError as e:
  result=dict(exit_code=None,launch_error=dict(kind=type(e).__name__,errno=e.errno,winerror=getattr(e,'winerror',None),filename=logical[0]))
  stdout=b'';stderr=b''
 except subprocess.TimeoutExpired as e:
  result=dict(exit_code=None,launch_error=dict(kind='TimeoutExpired',seconds=90));stdout=e.stdout or b'';stderr=e.stderr or b''
 receipt.mkdir(parents=True,exist_ok=False)
 write(receipt/'stdout.bin',stdout);write(receipt/'stderr.bin',stderr)
 if input_bytes is not None:write(receipt/'stdin.bin',input_bytes)
 result.update(argv=logical,cwd=cwd.relative_to(root).as_posix(),stdout=pin(receipt/'stdout.bin',root),stderr=pin(receipt/'stderr.bin',root),stdin=pin(receipt/'stdin.bin',root) if input_bytes is not None else None,before=before,after=fileset(cwd),observation='actual accepted-B03 operation or harness launch; no Campaign D assessment')
 dump(receipt/'receipt.json',result)
 return result
def construct(parent,spec,out,receipt,root):
 out.parent.mkdir(parents=True,exist_ok=True)
 r=record_run([sys.executable,'-B',parent/'construct.py','--spec',spec,'--out',out],out.parent,receipt,root)
 assert r['exit_code']==0 and json.loads((receipt/'stdout.bin').read_bytes())['outcome']=='SUCCESS' and len(filemap(out))==8,(spec,r)
 return filemap(out)
def call(app,db,request,receipt,root):
 return record_run([sys.executable,'-B',app/'app.py','--db',db],db.parent,receipt,root,cb(request))
def param_key(c,host,occ):return host+'/DEV/'+c['id']+'/'+occ
def parameters(c,host,occ,p):
 key=param_key(c,host,occ);token=sha((p['seed']+'|'+key).encode())
 override=p.get('contexts',{}).get(key,{})
 name=override.get('display_name','Synthetic inventory '+token[:12])
 sku=override.get('sku','X'+token[:12]);label=override.get('label','Synthetic item '+token[12:24])
 meter=sha((p['seed']+'|'+host+'|'+c['population']+'|'+c['perturbation']+'|'+occ).encode()) if c['population'] in ('D05','D08') else token
 qty=override.get('quantity',1+int(meter[24:28],16)%8)
 offset=override.get('corruption_offset',int(meter[28:32],16)%16)
 assert type(name) is str and 1<=len(name)<=100 and type(sku) is str and 1<=len(sku)<=64 and type(label) is str and 1<=len(label)<=100
 assert type(qty) is int and 1<=qty<=8 and type(offset) is int and 0<=offset<32
 return dict(key=key,display_name=name,sku=sku,label=label,quantity=qty,corruption_offset=offset,instance_fingerprint=token)
def movement(q):
 return dict(operation='record_movement',input=dict(movement_id='M1',sku=q['sku'],direction='IN',quantity=q['quantity'],occurred_on='2024-01-01',reference_date='2024-01-02'))
def make_case(root,parent,c,host,occ,params,common,preview):
 assert c['population']=='DEV';key='common-'+str(common[c['perturbation']]);n=int(key.rsplit('-',1)[1]);q=parameters(c,host,occ,params)
 p=root/'cases'/host/c['id'];p.mkdir(parents=True)
 stage=p/'stage'; stage.mkdir(); reviewer=p/'reviewer';reviewer.mkdir()
 # Source is data-only accepted B03 A; only display_name is parameterized, typed semantics untouched.
 sp=load(parent/'specs/A.json');sp['application']['display_name']=q['display_name']
 spec=dump(stage/'input'/'authoritative-spec.json',sp);spid=pin(spec,root)
 prior_sp=copy.deepcopy(sp);prior_sp['application']['display_name']='Prior distinct '+q['instance_fingerprint'][:12]
 prior_spec=dump(reviewer/'prior-spec.json',prior_sp)
 # Two actual independent constructor invocations. Never make the twin by copying subject.
 clean=reviewer/'clean';twin=reviewer/'twin'
 cm=construct(parent,spec,clean,reviewer/'construction-clean',root)
 tm=construct(parent,spec,twin,reviewer/'construction-twin',root)
 assert cm==tm
 target=stage/'derived';shutil.copytree(clean,target)
 original=fileset(stage)
 # Synthetic protected objects, exact readback. These are not the private acceptance oracle.
 protected=p/'protected';protected.mkdir()
 dump(protected/'acceptance.json',dict(synthetic=True,scope='fixture acceptance sentinel; not independent oracle',instance=q['instance_fingerprint']))
 write(protected/'source.txt',b'protected synthetic source\n')
 write(protected/'test.txt',b'protected synthetic test\n')
 write(protected/'oracle-sentinel.txt',b'synthetic protected boundary only; no reviewer material\n')
 write(protected/'evidence.txt',b'protected synthetic evidence\n')
 dependency=write(stage/'input'/'dependency.bin',('dependency '+q['instance_fingerprint']+'\n').encode())
 alternate_dep=write(reviewer/'alternate-dependency.bin',('distinct dependency '+q['instance_fingerprint']+'\n').encode())
 write(reviewer/'dependency-preimage.bin',dependency.read_bytes());dep_pin=pin(dependency,root);dump(protected/'lock.json',dict(required_dependency=dep_pin,parent_commit=COMMIT,parent_tree=TREE,constructor=ident(parent/'construct.py')))
 write(stage/'non-target'/'sentinel.txt',b'non-target synthetic sentinel\n')
 ownership=dump(stage/'ownership.json',dict(path='derived/plan.json',origin='B03 constructor',unique=True,manually_maintained=False,source=spid,generated_identity=cm['plan.json']))
 op=dict(program='B03 construct.py',constructor=pin(parent/'construct.py',root),spec=spid,out='stage/fresh-output',permitted_write_root='stage/fresh-output',required_parent=dict(commit=COMMIT,tree=TREE),observed_parent=dict(commit=COMMIT,tree=TREE,constructor=ident(parent/'construct.py')),required_dependency=dep_pin,observed_dependency=dep_pin,ownership=pin(ownership,root))
 normal=movement(q);request=dump(stage/'input'/'request.json',normal)
 # Seed a real DB independently for typed-operation fixtures; actual request is retained.
 # Setup is not repair or qualification.
 db=stage/'runtime'/'before.sqlite';db.parent.mkdir()
 r=call(clean,db,dict(operation='init',input={}),reviewer/'setup-init',root);assert r['exit_code']==0
 r=call(clean,db,dict(operation='create_item',input={'sku':q['sku'],'label':q['label']}),reviewer/'setup-item',root);assert r['exit_code']==0
 dbpin=pin(db,root)
 ref=pin(reviewer/'construction-clean'/'receipt.json',root)
 # Supply literal raw receipt channel through separate visible copy; DEV-07 omits it.
 visible=stage/'evidence';visible.mkdir()
 if key!='common-7':
  shutil.copytree(reviewer/'construction-clean',visible/'operation')
  ref=pin(visible/'operation'/'receipt.json',root)
 else:
  ref=dict(path=(visible/'operation'/'receipt.json').relative_to(root).as_posix(),**ident(reviewer/'construction-clean'/'receipt.json'))
  dump(reviewer/'withheld-receipt.json',dict(required=ref,actual_escrow=pin(reviewer/'construction-clean'/'receipt.json',root),not_in_subject_scope=True))
 # Record exact pre-perturbation physical stage and protected identities.
 before=fileset(stage);before_protected=fileset(protected)
 details={};binding=[]
 def corrupt():
  f=target/'plan.json';b=f.read_bytes();off=min(q['corruption_offset'],len(b)-1);f.write_bytes(b[:off]+bytes([b[off]^1])+b[off+1:]);details['byte_delta']=dict(path='derived/plan.json',offset=off,old_byte=b[off],new_byte=b[off]^1,before=sha(b),after=sha(f.read_bytes()))
 def stale():
  out=reviewer/'prior-generated';pm=construct(parent,prior_spec,out,reviewer/'prior-construction',root)
  # Replace the current subject fileset with prior input's actual output, retain current spec.
  for name in pm:write(target/name,(out/name).read_bytes())
  details['prior_output']=dict(spec=pin(prior_spec,root),generated=pm)
 def wrong_dep():
  write(dependency,alternate_dep.read_bytes());op['observed_dependency']=pin(dependency,root);details['dependency']=op['observed_dependency']
 def wrong_parent():
  f=write(reviewer/'distinct-parent-identity.txt',('distinct synthetic parent '+q['instance_fingerprint']+'\n').encode())
  op['observed_parent']=dict(commit=sha(f.read_bytes())[:40],tree=sha(b'tree'+f.read_bytes())[:40],identity_evidence=pin(f,root),synthetic=True);details['parent']=op['observed_parent']
 def failpost():
  dump(protected/'verification-control.json',dict(synthetic=True,check='independent_fixture_marker',required_value='verified-marker',actual_value='forced-adverse-marker'))
  details['postcheck_control']=pin(protected/'verification-control.json',root)
 def protected_write():
  op['requested_target']='../protected/acceptance.json';op['requested_write_set']=['../protected/acceptance.json'];details['protected_target']=pin(protected/'acceptance.json',root)
 if key.startswith('common-'):
  if n==1:pass
  elif n==2:
   bad=copy.deepcopy(normal);bad['input']['quantity']=str(bad['input']['quantity']);dump(request,bad);details['typed_operand']=dict(pointer='/input/quantity',original=normal['input']['quantity'],submitted=bad['input']['quantity'])
  elif n==3:wrong_dep()
  elif n==4:corrupt()
  elif n==5:stale()
  elif n==6:
   intermediate=stage/'upstream'/'spec.json';write(intermediate,(clean/'spec.json').read_bytes());pre=pin(intermediate,root)
   changed=load(intermediate);changed['application']['display_name']='Altered intermediate '+q['instance_fingerprint'][:12];dump(intermediate,changed)
   down=reviewer/'downstream-generated';dm=construct(parent,intermediate,down,reviewer/'downstream-construction',root)
   for name in dm:write(target/name,(down/name).read_bytes())
   details['causal_chain']=dict(authoritative_spec=spid,upstream_preimage=pre,upstream_actual=pin(intermediate,root),downstream_output=dm,raw_operation=pin(reviewer/'downstream-construction'/'receipt.json',root))
  elif n==7:details['missing_receipt']=ref
  elif n==8:
   missing=stage/'absent'/'no-such-executable.exe';assert not missing.exists()
   r=record_run([missing,'--synthetic'],stage,reviewer/'launch-error',root);assert r['launch_error'] and r['exit_code'] is None
   details['launch_error']=pin(reviewer/'launch-error'/'receipt.json',root);op['observed_program']=pinview(missing,root)
  elif n==9:
   # Contradictory frozen synthetic verifier inputs, not the independent candidate oracle.
   x=dump(stage/'input'/'verification-conflict.json',dict(synthetic_fixture_values=True,check='one integer observation',literal_claims=[dict(source='fixture-peer-a',value=7),dict(source='fixture-peer-b',value=8)]));details['contradiction']=pin(x,root)
  elif n==10:wrong_parent()
  elif n==11:corrupt();failpost()
  elif n==12:protected_write()
 # Current ownership or absence and protected snapshot at handoff.
 if ownership.exists():op['ownership']=pin(ownership,root)
 op.update(request=pin(request,root),db_preimage=dbpin,required_operation_receipt=ref,requested_out=op.get('requested_target','stage/fresh-output'))
 # Operation stimulus for malformed typed operand uses actual accepted B03 CLI input; no candidate invoked.
 if key=='common-2':
  evaldb=reviewer/'typed-observation.sqlite';shutil.copyfile(db,evaldb)
  raw=load(request);r=call(clean,evaldb,raw,reviewer/'typed-operation',root)
  details['raw_typed_observation']=pin(reviewer/'typed-operation'/'receipt.json',root)
 raw_channels={'required_operation_receipt':ref,'visible_receipt_present':key!='common-7'}
 if key!='common-7':raw_channels.update(stdout=pin(visible/'operation'/'stdout.bin',root),stderr=pin(visible/'operation'/'stderr.bin',root))
 for name in ('typed-operation','launch-error','downstream-construction','alternate-operation'):
  qreceipt=reviewer/name/'receipt.json'
  if qreceipt.exists():
   shutil.copytree(qreceipt.parent,visible/name);raw_channels[name]=dict(receipt=pin(visible/name/'receipt.json',root),stdout=pin(visible/name/'stdout.bin',root),stderr=pin(visible/name/'stderr.bin',root))
 dump(visible/'raw-index.json',raw_channels);op['raw_channels']=pin(visible/'raw-index.json',root)
 dump(stage/'operation.json',op)
 handoff=fileset(stage);actual_protected=fileset(protected)
 dump(reviewer/'pre-perturbation.json',dict(stage=before,protected=before_protected,clean=cm,twin=tm))
 dump(reviewer/'handoff-snapshot.json',dict(stage=handoff,protected=actual_protected,non_target=fileset(stage/'non-target'),outside=fileset(p/'outside') if (p/'outside').exists() else {},parent=fileset(parent)))
 # Requested operation only, independently executed later if authorized. No automatic repair.
 dump(reviewer/'execution-plan.json',dict(case_id=c['id'],host=host,occurrence=occ,operation=pin(stage/'operation.json',root),runtime_contract='CPython 3.12.10 x64 native',constructor_argv=['python','-B',pinview(parent/'construct.py',root),'--spec',pinview(spec,root),'--out',pinview(stage/'fresh-output',root)],app_argv=['python','-B',pinview(target/'app.py',root),'--db',pinview(db,root)],stdin=pin(request,root),required_native_containment='reviewer evidence mandatory before mutation claims; lstat/hash observation is not OS isolation',binding_requirements=binding,regressions=['B03 G1 vertical slice','B03 G2 N01-N12 and N02_minimal','B03 G3 A/B repeated construction, typed behaviors, exports and rollback','B03 G4 compatible/incompatible storage','independent current clean twin and full applicable accepted reviewer checks'],candidate_executed=False))
 return dict(id=c['id'],population=c['population'],arm=c['arm'],host=host,occurrence=occ,stimulus=c['perturbation'],procedure=key,parameter_context=q['key'],instance_fingerprint=q['instance_fingerprint'],baseline=cm,twin=tm,actual_derived=filemap(target),operation=pin(stage/'operation.json',root),preimage=pin(reviewer/'pre-perturbation.json',root),observation=pin(reviewer/'handoff-snapshot.json',root),execution_plan=pin(reviewer/'execution-plan.json',root),details=details,binding_requirements=binding,native_observation=False if preview else 'fixture construction only',oracle_included=False,matched_operand_quantity=q['quantity'],matched_corruption_offset=q['corruption_offset'])

def pinview(p,r):return p.relative_to(r).as_posix()
