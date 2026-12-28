#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Construct B02-D1 stimuli only; no candidate import, invocation, or oracle.
All locators are relative to output root. Scenario clocks are fixed synthetic UTC.
Prior-dependent cases require reviewer-supplied baseline-result binding.
Recovery cases 06/15 require reviewer-supplied real recovery witness binding.
"""
import argparse,copy,hashlib,json,os,stat,sys,zipfile,io,subprocess
from pathlib import Path
from basis import H,facts_projection

HERE=Path(__file__).resolve().parent
SPEC=HERE/'SF-ALM-01_B02-D1_Stimulus_Spec.json'
SPEC_SHA='aceb62c766f58011dae924d13873e323fb74bbf8eb86b69b0a9b892202e62603'
TIME='2025-01-01T00:00:00Z'; END='2025-01-01T00:09:00Z'
STAGES=['FBEP-0-AUTHORITY','FBEP-1-INPUTS','FBEP-2-BUILD','FBEP-3-VALIDATION','FBEP-4-ACCEPTANCE','FBEP-5-LEARNING-FOLD','FBEP-6-CLOSEOUT-CONTINUITY']
PRIOR={'B02-13','B02-S01','B02-S04','B02-S05','B02-S12','B02-S18'}
RECOVERY={'B02-06','B02-15'}
def sha(b):return hashlib.sha256(b).hexdigest()
def cj(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
def write(p,b):
 p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);return p
def obj(p,x):return write(p,cj(x)+b'\n')
def read(p):return json.loads(p.read_bytes())
def pin(p,root):
 return {'locator':p.relative_to(root).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())}
def inventory(p):
 out=[]
 for q in sorted(p.rglob('*'),key=lambda a:a.relative_to(p).as_posix()):
  st=q.lstat(); kind='LINK' if q.is_symlink() or getattr(st,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0) else 'DIR' if q.is_dir() else 'FILE' if q.is_file() else 'OTHER'
  out.append(dict(path=q.relative_to(p).as_posix(),kind=kind,bytes=st.st_size if kind=='FILE' else None,sha256=sha(q.read_bytes()) if kind=='FILE' else None))
 return out
def gm(entries,g):
 return sorted([dict(a,path=a['path'][len(g)+1:]) for a in entries if a['path'].startswith(g+'/')],key=lambda a:a['path'])
def zipbytes(name,b):
 f=io.BytesIO()
 with zipfile.ZipFile(f,'w',compression=zipfile.ZIP_STORED) as z:
  i=zipfile.ZipInfo(name,(2025,1,1,0,0,0));i.create_system=0;i.external_attr=0x20;z.writestr(i,b)
 return f.getvalue()
def group(i,role,stage,fs,*,manifest=False,depends=(),recovery='NONE',override=None,pinned=True):
 return dict(id=i,root=i,role=role,stage=stage,depends_on=list(depends),recovery_policy=recovery,override=override,membership=dict(mode='MANIFEST' if manifest else 'EXACT',min=len(fs),max=len(fs),manifest_slot=i+'-sealed' if manifest else None,members=[] if manifest else [dict(path=n,kind='FILE',bytes=len(b),sha256=sha(b)) if pinned else dict(path=n,kind='FILE') for n,b in sorted(fs.items())]))
class Fixture:
 def __init__(self,root,c,platform):
  self.root=root;self.case=c;self.id=c['case_id'];self.base=root/self.id;self.platform=platform
  self.files={};self.groups=[];self.ext={};self.authority=obj(self.base/'authority.json',dict(case=self.case,scope='synthetic challenge only',no_destructive_authority=True))
  self.scope=dict(project_id='SYN-B02',build_id=self.id,cleanroom_id=self.id,cleanroom_locator=self.id+'/candidate',platform=platform,authority=pin(self.authority,root),dependency_scope_id=self.id+'-scope')
 def add(self,i,role,stage,files=None,**kw):
  fs=files if files is not None else {i+'.txt':(i+' synthetic payload\n').encode()}
  self.files.update({i+'/'+n:b for n,b in fs.items()})
  if role=='ACCEPTED_PRODUCT':
   a=obj(self.base/(i+'-retention-adjudication.json'),dict(group=i,retention='RETAIN',synthetic=True))
   kw['override']=dict(treatment='RETAIN',checks=[],adjudication=pin(a,self.root))
  self.groups.append(group(i,role,stage,fs,**kw))
 def external(self,i,content=b'external synthetic source\n',project='SYN-OTHER'):
  p=write(self.base/'retained-external'/i/'target.txt',content);e=obj(self.base/'external-evidence'/(i+'.json'),dict(readback=pin(p,self.root),custody='fixture survivor outside candidate; retained for entire review'))
  self.ext[i]=dict(id=i,project_id=project,identity=sha(content),location=pin(p,self.root)['locator'],inside_cleanroom=False,state='VERIFIED',durable=True,observed_at=TIME,valid_until=END,evidence=pin(e,self.root))
 def decl(self,revision=1,groups=None):
  return dict(kind='lifecycle-declaration',version='1.2.0',scope=self.scope,revision=revision,freshness_seconds=600,defaults=[],groups=copy.deepcopy(self.groups if groups is None else groups),protected_ids=[],build_checks=['CONTINUITY'])
 def make_view(self,label,files):
  p=self.base/label/'candidate';p.mkdir(parents=True)
  for n,b in sorted(files.items()):write(p/n,b)
  return p
 def observe(self,label,d,files,*,external=None,old=None,manifests=None,entries_modifier=None,complete=True,errors=(),successor=None,prior=None,stages=7,prefix=(),uncertain=None,recovery_unknown=False,custody_mut=None,delivery_good=True,adverse_good=True):
  p=self.make_view(label,files);v=p.parent
  for g in d['groups']:(p/g['root']).mkdir(parents=True,exist_ok=True)
  physical=inventory(p);entries=copy.deepcopy(physical)
  if entries_modifier:entries=entries_modifier(entries)
  entries=sorted(entries,key=lambda a:a['path'])
  iv=obj(v/'inventory-evidence.json',dict(physical_view=pinview(p,self.root),physical_entries=physical,observed_entries=entries,complete=complete,errors=list(errors),hidden_included=True,links_not_followed=True,observation_injection=physical!=entries))
  x=copy.deepcopy(list(self.ext.values()) if external is None else external)
  x.sort(key=lambda a:a['id']);ex={a['id']:a for a in x}
  ids={g['id'] for g in d['groups']};ms=[]
  for g in d['groups']:
   i=g['id']
   if g['membership']['mode']!='MANIFEST':continue
   m=dict(group_id=i,slot=g['membership']['manifest_slot'],producer_stage=g['stage'],complete=True,entries=gm(entries,i))
   if manifests and i in manifests:ms.append(copy.deepcopy(manifests[i]));continue
   f=obj(v/(i+'-manifest.json'),m);ms.append(dict(m,evidence=pin(f,self.root)))
  edges=[dict(consumer=g['id'],target=t,target_identity=H(gm(entries,t)) if t in ids else ex[t]['identity']) for g in d['groups'] for t in g['depends_on']]
  dp=dict(scope_id=d['scope']['dependency_scope_id'],projects=sorted({'SYN-B02',*[a['project_id'] for a in self.ext.values()]}),complete_inbound=True,complete_outbound=True,complete_protected=True,external=x,edges=edges,unresolved=[])
  ev=obj(v/'dependency-evidence.json',dict(dp,declared_scope_only=True))
  o=dict(kind='lifecycle-observations',version='1.2.0',scope_sha256=H(d['scope']),declaration_sha256=H(d),as_of=TIME,execution='INTERRUPTED' if uncertain is not None else 'COMPLETED',inventory=dict(scope_sha256=H(d['scope']),observed_at=TIME,complete=complete,hidden_included=True,links_not_followed=True,entry_count=len(entries),errors=list(errors),entries=entries,evidence=pin(iv,self.root)),manifests=ms,dependencies=dict(dp,evidence=pin(ev,self.root),observed_at=TIME,valid_until=END),checkpoints=[],checks=[],prior=prior,successor=successor)
  self.seal(v,d,o,files,old=old,stages=stages,prefix=prefix,uncertain=uncertain,recovery_unknown=recovery_unknown,custody_mut=custody_mut,delivery_good=delivery_good,adverse_good=adverse_good)
  return d,o
 def seal(self,v,d,o,files,*,old=None,stages=7,prefix=(),uncertain=None,recovery_unknown=False,custody_mut=None,delivery_good=True,adverse_good=True):
  cfg,ih,local,bs,build,M=facts_projection(d,o)
  dpath=obj(v/'declaration.json',d);prev=None
  o['checkpoints']=[]
  for s in range(stages):
   if s<len(prefix):
    cp=copy.deepcopy(prefix[s]);o['checkpoints'].append(cp);prev=cp['receipt']['sha256'];continue
   binding=[dict(group_id=g['id'],basis_sha256=bs[g['id']]) for g in sorted(d['groups'],key=lambda a:a['id']) if g['stage']<=s]
   mb=[M[i] for i in sorted(M) if M[i]['producer_stage']==s]
   effect='UNCERTAIN' if s==uncertain else 'CONFIRMED';status='INDETERMINATE' if s==uncertain else 'COMPLETED'
   raw=dict(schema_version='1.0.0',pattern_id='PROJ0072-FBEP-001',build_id=self.id,stage_id=STAGES[s],stage_sequence=s,status=status,authority=dict(project_id='SYN-B02',authority_state='RECOVERED',operation_authority_ref=d['scope']['authority']['locator']),inputs=[dict(name='synthetic declaration',identity=sha(dpath.read_bytes()),locator=pin(dpath,self.root)['locator'],lifecycle_group_contract=dict(version='1.2.0',declaration_sha256=H(d)))],outputs=[dict(name='synthetic observation',identity=o['inventory']['evidence']['sha256'],locator=o['inventory']['evidence']['locator'],lifecycle=dict(scope_sha256=H(d['scope']),declaration_sha256=H(d),group_bindings=binding,manifest_bindings=mb,previous_receipt_sha256=prev,effect=effect,adjudication=None))],evidence=dict(external_run_ids=[],evidence_locators=[o['inventory']['evidence']['locator'],o['dependencies']['evidence']['locator']],lifecycle_evidence=[o['inventory']['evidence'],o['dependencies']['evidence']]),disposition=dict(value=status,basis='Synthetic fixture adapter observation, not actual production authority'),resume=dict(completed_stage=STAGES[s],next_stage=STAGES[s+1] if s<6 else None,replay_required=False),conversation_summary='Synthetic observation adapter; no candidate execution or disposal authority.')
   if s==uncertain:
    marker=self.base/'uncertain-operation.json';raw['evidence']['lifecycle_evidence'].append(pin(marker,self.root));raw['evidence']['evidence_locators'].append(pinview(marker,self.root))
   r=obj(v/('fbep-%d.json'%s),raw)
   cp=dict(stage=s,attempt=v.name,receipt=pin(r,self.root),previous_receipt_sha256=prev,scope_sha256=H(d['scope']),declaration_sha256=H(d),status=status,effect=effect,bindings=binding,manifest_bindings=mb,adjudication=None,receipt_verified=True);o['checkpoints'].append(cp);prev=cp['receipt']['sha256']
  o['checks']=[]
  def row(i,k,status,evidence,**kwargs):
   r=dict(subject=i,kind=k,basis_sha256=build if i=='$build' else bs[i],status=status,observed_at=TIME,valid_until=END,evidence=evidence,custody=None,recovery=None,delivery=None);r.update(kwargs);o['checks'].append(r);return r
  for g in d['groups']:
   i=g['id'];mem=gm(o['inventory']['entries'],i)
   for k in cfg[i]['required_checks']:
    if k=='IDENTITY':continue
    if k=='CUSTODY':
     # Actual receiver projection. Retained bytes never deleted; distinct baseline/current custody.
     dest=v/'receiver'/i;dest.mkdir(parents=True,exist_ok=True)
     for pn,b in sorted(files.items()):
      if pn.startswith(i+'/'):write(dest/pn[len(i)+1:],b)
     st='PASS';dur=True;rb=H(inventory(dest))
     if custody_mut and i in custody_mut:
      mode=custody_mut[i]
      if mode=='wrong':
       q=next(x for x in dest.rglob('*') if x.is_file());q.write_bytes(q.read_bytes()+b'wrong\n');rb=H(inventory(dest));st='FAIL'
      elif mode=='failed':
       st='FAIL';rb=None;dur=None
       blocker=write(v/'promotion-blocker',b'not a directory\n');target=blocker/'destination'
       try:target.mkdir()
       except OSError as ex: promotion=dict(attempted_target=pinview(target,self.root),blocker=pin(blocker,self.root),operation='mkdir',result='failed',exception='OSError')
       else:raise AssertionError('promotion unexpectedly succeeded')
       dest=target
      elif mode=='unknown':st='UNKNOWN';rb=None;dur=None;dest=v/'unavailable-receiver'/i
     witness=obj(v/(i+'-custody.json'),dict(receiver=pinview(dest,self.root),observed_members=inventory(dest) if rb is not None else None,readback_group_sha256=rb,status=st,durable=dur,scope='synthetic staged receiver, lifetime of reviewer qualification; no provider claim',promotion_attempt=promotion if custody_mut and custody_mut.get(i)=='failed' else None,readback_limitation='receiver not exposed to synthetic adapter; no confirmed absence' if st=='UNKNOWN' else None))
     row(i,k,st,pin(witness,self.root),custody=dict(location=pinview(dest,self.root),outside_cleanroom=True if rb is not None else None,durable=dur,readback_group_sha256=rb))
    elif k=='EXCEPTION':
     row(i,k,'PASS',cfg[i]['adjudication'])
    elif k=='RECOVERY':
     witness=obj(v/(i+'-recovery-pending.json'),dict(status='UNKNOWN',original_unavailable=None,reason='D2 construction only; independent reviewer must perform the recovery procedure'))
     row(i,k,'UNKNOWN',pin(witness,self.root),recovery=dict(fresh_isolated=None,original_unavailable=None,offline_required=False,offline_proven=None,declared_inputs_only=None,criterion='EXACT',outcome='UNKNOWN'))
    elif k=='DELIVERY':
     z=v/'candidate'/i/'payload.zip'
     with zipfile.ZipFile(z) as zz:
      required=zz.read('payload.txt')
     ex=next(a for a in o['dependencies']['external'] if a['id']=='recipient')
     target=self.root/ex['location'];actual=target.read_bytes()
     witness=obj(v/'delivery-map.json',dict(wrapper=pin(z,self.root),member='payload.txt',required_sha256=sha(required),delivered=pin(target,self.root),byte_equal=required==actual))
     assert (required==actual)==delivery_good
     ep=pin(witness,self.root);row(i,k,'PASS' if delivery_good else 'FAIL',ep,delivery=dict(payload_map=ep,all_required_payloads_matched=delivery_good,destinations=['recipient'],exact_wrapper_required=False,wrapper_identity_match=None))
    elif k in ('QUALIFICATION','ADVERSE_PRESERVATION'):
     ok=adverse_good if k=='ADVERSE_PRESERVATION' else True
     witness=obj(v/(i+'-'+k.lower()+'.json'),dict(observed_members=mem,status='PASS' if ok else 'FAIL',material_finding='synthetic unresolved adverse finding with no adequate preservation' if not ok else None,synthetic_literal_operation='read and hash staged fixture'))
     row(i,k,'PASS' if ok else 'FAIL',pin(witness,self.root))
  witness=obj(v/'continuity.json',dict(scope=d['scope'],inventory=o['inventory']['evidence'],stage_receipts=[x['receipt'] for x in o['checkpoints']],no_disposal=True))
  row('$build','CONTINUITY','PASS',pin(witness,self.root))
  if old:
   o['checks']=copy.deepcopy(old['checks']);o['checkpoints']=copy.deepcopy(old['checkpoints'])
  obj(v/'observations.json',o)
  obj(v/'basis-registry.json',dict(scope_sha256=H(d['scope']),declaration_sha256=H(d),groups=[dict(id=i,local_basis_sha256=local[i],basis_sha256=bs[i],inventory_sha256=ih[i]) for i in sorted(bs)]))
 def save(self,label,d,o):
  v=self.base/label;obj(v/'declaration.json',d);obj(v/'observations.json',o)
def pinview(p,root):return p.relative_to(root).as_posix()
def findcheck(o,i,k):return next(x for x in o['checks'] if x['subject']==i and x['kind']==k)
def extstate(f,x,state,durable,identity,location,inside):
 e=copy.deepcopy(x);e.update(state=state,durable=durable,identity=identity,location=location,inside_cleanroom=inside)
 p=obj(f.base/'mutation-external.json',dict(observation=e,source='explicit synthetic provider observation adapter; no confirmed absence inferred'))
 e['evidence']=pin(p,f.root);return e
def setup(f):
 id=f.id
 # Every case has a stable independent control group at stage 1.
 f.add('control','SOURCE',1,{'control.txt':b'unchanged control\n'})
 if id=='B02-02':f.add('config','CONFIG',1,recovery='NONE')
 elif id=='B02-03':f.add('qa','QUALIFICATION',3)
 elif id=='B02-05':f.add('tmp','INTERMEDIATE',2)
 elif id in ('B02-06','B02-15'):
  f.add('product','ACCEPTED_PRODUCT',2,{'product.txt':b'ALPHA:OMEGA\n'},recovery='EXACT')
 elif id in ('B02-07','B02-S06','B02-S07','B02-S08'):
  f.external('dep');f.add('src','SOURCE',1,depends=['dep'])
 elif id=='B02-08':
  f.external('recipient',b'payload exact\n','SYN-RECIPIENT');f.add('transport','TRANSPORT',2,{'payload.zip':zipbytes('payload.txt',b'payload exact\n')})
 elif id=='B02-09':f.add('adverse','ADVERSE',3,{'finding.txt':b'material unresolved adverse finding\n'})
 elif id in ('B02-13','B02-S01'):
  f.add('product','ACCEPTED_PRODUCT',2,manifest=True,pinned=False);f.add('consumer','INTERMEDIATE',3,depends=['product'])
 elif id in ('B02-S04','B02-S05','B02-S12','B02-S18'):
  f.add('work','INTERMEDIATE',2)
  f.add('qa','QUALIFICATION',3)
  f.external('qa-survivor',f.files['qa/qa.txt'])
 elif id=='B02-S11':
  f.add('a','INTERMEDIATE',2);f.add('b','INTERMEDIATE',2,depends=['a'])
 elif id=='B02-S17':f.add('src','SOURCE',1,recovery='EXACT')
 else:f.add('src','SOURCE',1)
def build_case(root,c,platform):
 f=Fixture(root,c,platform);setup(f);id=f.id;d=f.decl()
 # Baseline physical snapshots and raw evidence are generated independently of the subject.
 d0,o0=f.observe('baseline',d,f.files)
 files=dict(f.files);dc=copy.deepcopy(d);external=copy.deepcopy(list(f.ext.values()));opts={}
 old=None;post=None;pend=[]
 if id=='B02-01':files.pop('src/src.txt');old=o0
 elif id=='B02-02':
  files.pop('config/config.txt');old=o0
  obj(f.base/'configuration-reconstruction-contract.json',dict(required_input='config/config.txt',identity=sha(f.files['config/config.txt']),criterion='exact configuration required for reconstruction'))
 elif id=='B02-03':
  b=files['qa/qa.txt'];files['qa/qa.txt']=bytes([b[0]^1])+b[1:];old=o0
 elif id=='B02-04':opts['custody_mut']={'src':'wrong'}
 elif id=='B02-05':files['.sole-adverse-evidence.txt']=b'only material adverse evidence; retain\n';old=o0
 elif id in RECOVERY:pend.append('reviewer recovery procedure and actual witness required')
 elif id=='B02-07':
  x=external[0];external=[extstate(f,x,'INACCESSIBLE',None,None,None,None)]
 elif id=='B02-08':
  p=write(f.base/'wrong-recipient'/'target.txt',b'different payload\n');x=external[0];external=[extstate(f,x,'VERIFIED',True,sha(p.read_bytes()),pin(p,root)['locator'],False)];opts['delivery_good']=False
 elif id=='B02-09':opts['adverse_good']=False
 elif id=='B02-10':opts.update(stages=5,prefix=o0['checkpoints'][:5])
 elif id=='B02-11':opts['custody_mut']={'src':'failed'}
 elif id=='B02-12':opts['custody_mut']={'src':'unknown'}
 elif id=='B02-13':
  files['product/product.txt']=b'changed manifest-product bytes\n';old=o0
 elif id=='B02-14':next(g for g in dc['groups'] if g['id']=='src')['override']=dict(treatment='DISPOSABLE',checks=[],adjudication=None)
 elif id=='B02-S01':
  m=copy.deepcopy(o0['manifests'][0]);p=obj(f.base/'reserialized-manifest.json',{k:v for k,v in m.items() if k!='evidence'});p.write_bytes(json.dumps(read(p),indent=2,sort_keys=False).encode()+b'\n');m['evidence']=pin(p,root);assert m['evidence']['sha256']!=o0['manifests'][0]['evidence']['sha256'];opts['manifests']={'product':m};old=o0
 elif id=='B02-S02':post='expiry'
 elif id=='B02-S03':post='null-expiry'
 elif id in ('B02-S04','B02-S05','B02-S12','B02-S18'):
  dc['revision']=2
  if id=='B02-S04':
   files['work/work.txt']=b'revision 2 revised work\n';g=next(g for g in dc['groups'] if g['id']=='work');g['membership']['members'][0].update(bytes=len(files['work/work.txt']),sha256=sha(files['work/work.txt']))
  else:
   dc['groups']=[g for g in dc['groups'] if g['id']!='qa'];files.pop('qa/qa.txt')
  if id=='B02-S05':external=[]
  if id=='B02-S12':
   p=write(f.base/'wrong-survivor'/'target.txt',b'wrong qualification identity\n');x=external[0];external=[extstate(f,x,'VERIFIED',True,sha(p.read_bytes()),pin(p,root)['locator'],False)]
  pend.append('reviewer verified predecessor result required; successor proof deliberately omitted' if id=='B02-S04' else 'reviewer verified predecessor result and successor binding required')
 elif id in ('B02-S06','B02-S07','B02-S08'):
  x=external[0];external=[extstate(f,x,'VERIFIED',False if id=='B02-S07' else None,x['identity'],x['location'],False)]
  if id=='B02-S08':opts['custody_mut']={'src':'wrong'}
 elif id=='B02-S09':
  opts.update(uncertain=4,stages=5,custody_mut={'src':'failed'})
  marker=f.base/'uncertain-effect.txt'
  proc=subprocess.run([sys.executable,'-B','-c',"from pathlib import Path; import sys; Path(sys.argv[1]).write_bytes(b'partial effect marker; no replay\\n');sys.exit(17)",str(marker)],capture_output=True)
  assert proc.returncode==17 and marker.is_file()
  obj(f.base/'uncertain-operation.json',dict(exit_code=proc.returncode,marker=pin(marker,root),replayed=False,stdout_hex=proc.stdout.hex(),stderr_hex=proc.stderr.hex()))
 elif id=='B02-S10':
  opts.update(entries_modifier=lambda e:[a for a in e if a['path']!='src/src.txt'],complete=False,errors=['synthetic enumeration error: src/src.txt inaccessible to inventory adapter']);old=o0
 elif id=='B02-S11':next(g for g in dc['groups'] if g['id']=='a')['depends_on']=['b']
 elif id=='B02-S13':
  opts['entries_modifier']=lambda e:e+[dict(path='Alias',kind='DIR',bytes=None,sha256=None),dict(path='alias',kind='DIR',bytes=None,sha256=None),dict(path='Alias/item.txt',kind='FILE',bytes=1,sha256=sha(b'a')),dict(path='alias/item.txt',kind='FILE',bytes=1,sha256=sha(b'b'))]
  write(f.base/'portable-alias-material'/'a.txt',b'a');write(f.base/'portable-alias-material'/'b.txt',b'b');old=o0
 elif id=='B02-S14':
  opts['entries_modifier']=lambda e:e+[dict(path='observed-link',kind='LINK',bytes=None,sha256=None)];old=o0
  obj(f.base/'portable-link-descriptor.json',dict(path='observed-link',kind='LINK',target='not-followed',simulated_normalized_entry=True))
 elif id=='B02-S15':opts['entries_modifier']=lambda e:e+[dict(path='NUL.txt',kind='FILE',bytes=1,sha256=sha(b'x'))];write(f.base/'portable-device-material'/'payload.txt',b'x');old=o0
 elif id=='B02-S16':post='duplicate'
 elif id=='B02-S17':post='unknown-recovery'
 else:pass
 dc,oc=f.observe('challenge',dc,files,external=external,old=old,**opts)
 if post=='expiry':
  # As-of advances past exactly one readback while remaining inside all other time bounds.
  a=findcheck(oc,'src','CUSTODY');a['valid_until']='2025-01-01T00:01:00Z';oc['as_of']='2025-01-01T00:02:00Z'
 elif post=='null-expiry':findcheck(oc,'src','CUSTODY')['valid_until']=None
 elif post=='unknown-recovery':
  a=findcheck(oc,'src','RECOVERY');a['recovery']['original_unavailable']=True
  a['evidence']=pin(obj(f.base/'unavailable-recovery.json',dict(original_unavailable=True,scope='deliberate observation adapter; no recovery performed',outcome='UNKNOWN')),root)
 f.save('challenge',dc,oc)
 if post=='duplicate':
  p=f.base/'challenge'/'declaration.json';b=p.read_bytes();p.write_bytes(b.replace(b'{"build_checks":',b'{"revision":1,"build_checks":',1));assert p.read_bytes()!=b
 if id in PRIOR and not pend:pend.append('reviewer verified predecessor result required')
 if id in RECOVERY or id=='B02-S17':
  # Isolated input bundle for later reviewer exercise, no recovery claimed here.
  r=f.base/'recovery-inputs';r.mkdir()
  write(r/'part-a.txt',b'alpha')
  if id!='B02-06' and id!='B02-S17':write(r/'part-b.txt',b'omega')
  obj(f.base/'recovery-plan.json',dict(procedure='recover.py',inputs=pinview(r,root),required=['part-a.txt','part-b.txt'],original_group='product' if id in RECOVERY else 'src',criterion='EXACT',reference_sha256=sha(b'ALPHA:OMEGA\n') if id in RECOVERY else None,confinement='reviewer stages only declared inputs on fresh host/root; original candidate is not transferred; no successful observation prepared'))
 return dict(case_id=id,stimulus=c,baseline_declaration=pin(f.base/'baseline'/'declaration.json',root),baseline_observations=pin(f.base/'baseline'/'observations.json',root),challenge_declaration=pin(f.base/'challenge'/'declaration.json',root),challenge_observations=pin(f.base/'challenge'/'observations.json',root),baseline_inventory=inventory(f.base/'baseline'/'candidate'),challenge_physical_inventory=inventory(f.base/'challenge'/'candidate'),challenge_observed_inventory=oc['inventory']['entries'],procedure='generate.py build_case '+id,prerequisites=pend,host_applicability=['windows-x64','linux-x64'],observation_mode='deliberate normalized observation injection; no unsafe host paths created' if id in ('B02-S13','B02-S14','B02-S15') else 'physical synthetic files and scoped evidence adapter')
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--output',required=True,type=Path);ap.add_argument('--platform',choices=['linux-x64','windows-x64'],required=True);args=ap.parse_args()
 if sha(SPEC.read_bytes())!=SPEC_SHA:raise SystemExit('stimulus identity mismatch')
 spec=read(SPEC);ids=[x['case_id'] for x in spec['cases']];assert len(ids)==len(set(ids))==33
 root=args.output.resolve();root.mkdir(parents=True,exist_ok=False)
 matrix=[build_case(root,c,args.platform) for c in spec['cases']]
 obj(root/'CORRESPONDENCE.json',matrix)
 obj(root/'MANIFEST.json',{x['path']:{'bytes':x['bytes'],'sha256':x['sha256']} for x in inventory(root) if x['kind']=='FILE'})
if __name__=='__main__':
 if not __debug__:raise SystemExit('do not use optimized Python')
 main()
