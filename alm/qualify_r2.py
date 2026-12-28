#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Public safe native synthetic adapter; acceptance expectations from A02-R2, A03-R1, B01, not candidate."""
import copy,json,hashlib,os,platform,sys,subprocess,tempfile,datetime,stat,urllib.request,zipfile,gzip,base64
from pathlib import Path
from r2_basis import H,cj,sha,calc,registry,nom,union,STAGES,V
import qualify as old_harness
HERE=Path(__file__).resolve().parent
ROOT=Path(os.environ.get('RUNNER_TEMP',tempfile.gettempdir()))/'sf-alm-01-a03-r2-evidence'
ROOT.mkdir(parents=True,exist_ok=True)
old_harness.ROOT=ROOT
E=json.loads(gzip.decompress(base64.b64decode((HERE/'Examples-R2.json.gz.b64').read_bytes())))
NOW=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
def ts(t):return t.strftime('%Y-%m-%dT%H:%M:%SZ')
TIME=ts(NOW);END=ts(NOW+datetime.timedelta(minutes=10))
RAW={'src/main.txt':b'hello\n','out/app.txt':b'hello\n','evidence/accept.json':b'{"accepted":true}\n','work/build.tmp':b'tmp\n'}
def write(p,x):
 p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(cj(x)+b'\n');return p
def bytesfile(p,b):
 p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);return p
def pin(p):
 b=p.read_bytes();return dict(locator=p.relative_to(ROOT).as_posix(),bytes=len(b),sha256=sha(b))
def proof(label,x):return pin(write(ROOT/'proof'/f'{label}.json',x))
def snapshot(path):
 return [dict(path=p.relative_to(path).as_posix(),kind='DIR' if p.is_dir() else 'FILE',bytes=None if p.is_dir() else p.stat().st_size,sha256=None if p.is_dir() else sha(p.read_bytes())) for p in sorted(path.rglob('*'))]
def groupmembers(entries,root):
 return sorted([dict(x,path=x['path'][len(root)+1:]) for x in entries if x['path'].startswith(root+'/')],key=lambda x:x['path'])
def populate(label,raw,groups):
 live=ROOT/'workspaces'/label/'live';survive=ROOT/'workspaces'/label/'survive'
 # Actually recover into a distinct fresh area before constructing this snapshot.
 recover=ROOT/'workspaces'/label/'recovered';assert not live.exists()
 for path,data in raw.items():
  p=bytesfile(survive/path,data);assert p.read_bytes()==data
  if path.startswith('src/'):bytesfile(recover/path,p.read_bytes())
 for path,data in raw.items():bytesfile(live/path,data)
 entries=snapshot(live);assert entries
 for path,data in raw.items():assert (live/path).read_bytes()==(survive/path).read_bytes()==data
 return live,survive,recover,entries
def copy_model():return copy.deepcopy(E['predecessor']['declaration']),copy.deepcopy(E['predecessor']['observations'])
def scope_model(d,label='main'):
 d['scope']['cleanroom_locator']='synthetic://bounded/'+label
 d['scope']['platform']='windows-x64' if os.name=='nt' else 'linux-x64'
 d['scope']['authority']=proof('authority-'+label,dict(synthetic=True,scope=label,scope_id=d['scope']['dependency_scope_id'],authority='disclosed-only'))
 for g in d['groups']:
  if g['override']:
   g['override']['adjudication']=proof('adjudication-'+label,dict(group=g['id'],treatment=g['override']['treatment'],synthetic=True))
def material(d,o,label,raw,manifest_pin=None):
 live,survive,recovered,entries=populate(label,raw,d['groups'])
 o['as_of']=TIME
 inv=o['inventory'];inv.update(observed_at=TIME,scope_sha256=H(d['scope']),entries=entries,entry_count=len(entries),evidence=proof(label+'/inventory',dict(live=live.relative_to(ROOT).as_posix(),entries=entries,complete=True)))
 # Compute actual edge identities and manifest membership.
 members={g['id']:groupmembers(entries,g['root']) for g in d['groups']}
 for m in o['manifests']:
  m['entries']=members[m['group_id']]
  m['evidence']=manifest_pin or proof(label+'/manifest',dict(slot=m['slot'],producer_stage=m['producer_stage'],entries=m['entries'],observed=True))
 for e in o['dependencies']['edges']:
  if e['target'] in members:e['target_identity']=H(members[e['target']])
 dp=o['dependencies'];dp.update(observed_at=TIME,valid_until=END);dp['evidence']=proof(label+'/dependency-scope',{k:v for k,v in dp.items() if k!='evidence'})
 for a in o['checks']:
  i=a['subject'];k=a['kind'];a['observed_at']=TIME;a['valid_until']=END
  if k=='CUSTODY':
   g=next(g for g in d['groups'] if g['id']==i)
   root=survive/g['root'];rt=snapshot(root);assert rt==members[i]
   a['custody']=dict(location=root.relative_to(ROOT).as_posix(),outside_cleanroom=True,durable=True,readback_group_sha256=H(rt))
   a['evidence']=proof(label+'/custody-'+i,dict(readback=rt,location=a['custody']['location'],outside=True,retention='preserved for complete synthetic execution'))
  elif k=='RECOVERY':
   assert (recovered/'src/main.txt').read_bytes()==(survive/'src/main.txt').read_bytes()
   a['evidence']=proof(label+'/recovery-'+i,dict(recovered=snapshot(recovered),source=pin(survive/'src/main.txt'),original_absent_at_recovery=True,actual=True))
  elif k=='EXCEPTION':a['evidence']=next(g for g in d['groups'] if g['id']==i)['override']['adjudication']
  elif k=='QUALIFICATION':
   assert raw['out/app.txt']==raw['src/main.txt']
   if i=='qa':assert json.loads(raw['evidence/accept.json'])=={'accepted':True}
   a['evidence']=proof(label+'/qualified-'+i,dict(group=i,members=members[i],checked=True))
  else:a['evidence']=proof(label+'/continuity-inputs',dict(live=inv['evidence'],dependency=dp['evidence'],retained=snapshot(survive)))
 return live,survive,members
def seal(d,o,hr,label,prefix=(),count=7,uncertain=False):
 b=calc(d,o,hr);cps=[];prev=None
 dp=pin(write(ROOT/'proof'/label/'declaration.json',d))
 for s in range(count):
  if s<len(prefix):cp=copy.deepcopy(prefix[s]);cps.append(cp);prev=cp['receipt']['sha256'];continue
  bs=[dict(group_id=i,basis_sha256=b['group'][i]) for i,g in sorted(b['resolved'].items()) if g['stage']<=s]
  mb=[v for i,v in sorted(b['M'].items()) if v['producer_stage']==s]
  effect='UNCERTAIN' if uncertain and s==count-1 else 'CONFIRMED';status='INDETERMINATE' if effect=='UNCERTAIN' else 'COMPLETED'
  obs=proof(label+'/stage-observation-'+str(s),dict(stage=s,inventory=o['inventory']['evidence'],dependencies=o['dependencies']['evidence'],manifest_bindings=mb,group_bindings=bs,effect=effect))
  raw=dict(schema_version='1.0.0',pattern_id='PROJ0072-FBEP-001',build_id=d['scope']['build_id'],stage_id=STAGES[s],stage_sequence=s,status=status,authority=dict(project_id=d['scope']['project_id'],authority_state='RECOVERED',operation_authority_ref=d['scope']['authority']['locator']),inputs=[dict(name='declaration',identity=dp['sha256'],locator=dp['locator'],lifecycle_group_contract=dict(version=V,declaration_sha256=H(d)))],outputs=[dict(name='stage observation',identity=obs['sha256'],locator=obs['locator'],lifecycle=dict(scope_sha256=H(d['scope']),declaration_sha256=H(d),group_bindings=bs,manifest_bindings=mb,previous_receipt_sha256=prev,effect=effect))],evidence=dict(external_run_ids=[],evidence_locators=[obs['locator']],lifecycle_evidence=[obs]),disposition=dict(value=status,basis='Actual bounded synthetic observations; no disposal authority'),resume=dict(completed_stage=STAGES[s] if status=='COMPLETED' else STAGES[max(0,s-1)],next_stage=STAGES[s+1] if s<6 else None,replay_required=False),conversation_summary='Disclosed synthetic lifecycle witness; no production authorization.')
  rp=pin(write(ROOT/'proof'/label/f'fbep-{s}.json',raw))
  cps.append(dict(stage=s,attempt='actual-'+label.replace('/','-'),receipt=rp,previous_receipt_sha256=prev,scope_sha256=H(d['scope']),declaration_sha256=H(d),status=status,effect=effect,bindings=bs,manifest_bindings=mb,adjudication=None,receipt_verified=True));prev=rp['sha256']
 o['checkpoints']=cps;o['scope_sha256']=H(d['scope']);o['declaration_sha256']=H(d)
 for a in o['checks']:
  a['basis_sha256']=b['build'] if a['subject']=='$build' else b['group'][a['subject']]
  if a['kind']!='EXCEPTION':
   a['evidence']=proof(label+'/bound-'+a['subject']+'-'+a['kind'],dict(basis=a['basis_sha256'],evidence=a['evidence'],scope=H(d['scope']),observed_at=a['observed_at'],status=a['status']))
 return b
RESULTS=[]
def run(label,d,o,expected,aliases=()):
 # Candidate is the CLI subprocess, never imported to calculate test expectations.
 exp=copy.deepcopy(expected);reasons=exp.pop('required_reasons',[])
 if reasons:exp['required_reason']=reasons[0]
 reuse=exp.pop('eligible_reused_stages',None)
 if reuse:exp['reusable_checkpoint_stages']=reuse
 exp.pop('known_blocker_preserved',None)
 before=old_harness.snap(ROOT/'workspaces') if (ROOT/'workspaces').exists() else []
 x=old_harness.invoke(label,d,o,exp)
 r=json.loads((ROOT/'cases'/label/'actual.json').read_bytes())
 after=old_harness.snap(ROOT/'workspaces') if (ROOT/'workspaces').exists() else []
 if before!=after:x['errors'].append('workspace mutation')
 if not set(reasons)<=set(x['actual_reason_codes']):x['errors'].append('required reasons')
 if label in ('R2-02','R2-12','R2-02-unverified-auth'):
  expected_refs={'/observations/prior/new_removed_history/registry/records/0/required_identities/0','/observations/successor/removed_resolutions/0/survivor_bindings/0','/observations/dependencies/external/0'}
  if not any(q['code']=='DEPENDENCY_UNRESOLVED' and q['severity']=='BLOCKED' and expected_refs<=set(q['refs']) for q in r['reasons']):x['errors'].append('precise historical/current evidence references')
 if reuse and [c['stage'] for c in o['checkpoints'] if c['declaration_sha256']!=o['declaration_sha256']]!=reuse:x['errors'].append('prefix')
 x.update(aliases=list(aliases),historical_registry=r.get('historical_registry'),workspace_read_only=before==after,expected=expected,status='PASS' if not x['errors'] else 'FAIL')
 RESULTS.append(x);write(ROOT/'partial-results.json',RESULTS);return r
def prior_actual(label,d,o,r,new=None,verified=True):
 rp=pin(ROOT/'cases'/label/'actual.json')
 assert json.loads((ROOT/rp['locator']).read_bytes())==r
 assert r['declaration_sha256']==H(d) and r['observations_sha256']==H(o)
 return dict(version=V,declaration_revision=d['revision'],declaration_sha256=H(d),scope_sha256=H(d['scope']),result=rp,groups=[{k:g[k] for k in ('id','basis_sha256','local_basis_sha256','inventory_sha256')} for g in r['groups']],verified=verified,carried_history=r['historical_registry'],new_removed_history=new)
def acquire(p,rows,label,complete=True,verified=True):
 reg=registry(rows,complete,verified)
 return dict(registry=reg,evidence=proof(label+'/history-acquisition',dict(prior_result=p['result'],prior_declaration=p['declaration_sha256'],registry=reg)))
def auth(d,o,h,label,prefix=(),verified=True):
 s=o['successor'];s.update(historical_registry_sha256=h['registry_sha256'],nominations_sha256=H(nom(s['removed_resolutions'])),eligible_prior_receipts=[dict(stage=c['stage'],receipt=c['receipt']) for c in prefix],authorization_verified=verified)
 s['authorization']=proof(label+'/authorization',dict(scope=s['scope_sha256'],prior=s['prior_declaration_sha256'],successor=H(d),affected=s['affected_group_ids'],removed=s['removed_group_ids'],history=s['historical_registry_sha256'],nominations=s['nominations_sha256'],eligible=s['eligible_prior_receipts'],synthetic=True))
def initial(label,dependent=False,mutable=False):
 d,o=copy_model();scope_model(d,label)
 o['prior']=o['successor']=None
 if dependent:
  next(g for g in d['groups'] if g['id']=='out')['depends_on'].append('work');o['dependencies']['edges'].append(dict(consumer='out',target='work',target_identity=None));o['checks'].append(dict(subject='work',kind='CUSTODY',basis_sha256='0'*64,status='PASS',observed_at=TIME,valid_until=END,evidence=o['inventory']['evidence'],custody=None,recovery=None,delivery=None))
 if mutable:
  next(g for g in d['groups'] if g['id']=='src')['membership']['members']=[dict(path='main.txt',kind='FILE')]
 live,survive,mem=material(d,o,label,RAW);b=seal(d,o,registry([]),label)
 return d,o,b,live,survive,mem
def successor(label,d0,o0,b0,r0,mem0,mode,expected,aliases=()):
 d,o=copy.deepcopy(d0),copy.deepcopy(o0);d['revision']=2;d['groups']=[g for g in d['groups'] if g['id']!='qa'];o['checks']=[a for a in o['checks'] if a['subject']!='qa']
 raw={k:v for k,v in RAW.items() if not k.startswith('evidence/')}
 basep=prior_actual('base',d0,o0,r0)
 origin=next(x for x in basep['groups'] if x['id']=='qa')
 hreq=origin['inventory_sha256'];domain='GROUP_INVENTORY_SHA256'
 member=None
 if mode=='R2-12':hreq=mem0['qa'][0]['sha256'];domain='ARTIFACT_SHA256';member=mem0['qa'][0]['path']
 historic_file=ROOT/'workspaces'/'base'/'survive'/'evidence'/'accept.json'
 req=dict(id='qa-retained',required_identity_sha256=hreq,identity_domain=domain,member_path=member,evidence=proof(label+'/historic-required',dict(origin=origin,original=pin(historic_file),domain=domain,value=hreq)))
 root=dict(group_id='qa',origin_declaration_sha256=H(d0),origin_revision=1,origin_basis_sha256=origin['basis_sha256'],origin_inventory_sha256=origin['inventory_sha256'],origin_inventory_members=mem0['qa'] if member else None,required_identity_ids=['qa-retained'],required_identities=[req],evidence=proof(label+'/origin-roster',dict(prior=basep['result'],original=pin(historic_file),inventory=mem0['qa'],required=req)))
 correct=historic_file.read_bytes();wrong=b'wrong synthetic current evidence'
 if mode in ('R2-02','R2-02-unverified-auth','R2-07','R2-12'):content=wrong
 else:content=correct
 currentpath=bytesfile(ROOT/'workspaces'/label/'canonical'/'accept.json',content)
 current_members=snapshot(currentpath.parent)
 current_identity=sha(currentpath.read_bytes()) if member else H(current_members)
 ext=dict(id='qa-canonical',project_id=d['scope']['project_id'],identity=current_identity,location=currentpath.relative_to(ROOT).as_posix(),inside_cleanroom=False,state='VERIFIED',observed_at=TIME,valid_until=END,evidence=proof(label+'/current-readback',dict(pin=pin(currentpath),group_members=current_members,domain=domain)),durable=True)
 if mode=='R2-07':req['required_identity_sha256']=current_identity;req['evidence']=proof(label+'/substitution-claim',dict(claim=current_identity,original_pin=pin(historic_file)))
 complete=True
 if mode=='R2-03':req['required_identity_sha256']=None;complete=False
 if mode=='R2-06':root['required_identities']=[];complete=False
 basep['new_removed_history']=acquire(basep,[root],label,complete)
 o['prior']=basep
 if mode=='R2-05':ext.update(observed_at=ts(NOW-datetime.timedelta(minutes=10)),valid_until=ts(NOW-datetime.timedelta(seconds=1)))
 if mode=='R2-08':ext['durable']=False
 o['dependencies']['external']=[] if mode=='R2-04' else [ext]
 rr=dict(group_id='qa',origin_declaration_sha256=H(d0),origin_revision=1,prior_basis_sha256=origin['basis_sha256'],status='VERIFIED_RESOLVED',evidence_verified=True,observed_at=TIME,valid_until=END,evidence=proof(label+'/resolution-observation',dict(original=pin(historic_file),current=pin(currentpath),required=req['required_identity_sha256'],observed=current_identity,domain=domain,durable=ext['durable'])),survivor_bindings=[dict(required_identity_id='qa-retained',external_id='qa-canonical',observed_identity_domain=domain)])
 if mode in ('R2-03','R2-04','R2-05','R2-06'):
  rr['status']='UNKNOWN'
 if mode in ('R2-03','R2-04'):rr.update(evidence_verified=False,evidence=None,observed_at=None,valid_until=None)
 if mode=='R2-08':rr['status']='UNRESOLVED'
 o['successor']=dict(scope_sha256=H(d['scope']),prior_declaration_sha256=H(d0),successor_declaration_sha256=H(d),affected_group_ids=['qa'],removed_group_ids=['qa'],authorization=None,authorization_verified=True,historical_registry_sha256=None,nominations_sha256=None,removed_resolutions=[rr],eligible_prior_receipts=[])
 _,_,_=material(d,o,label,raw,o0['manifests'][0]['evidence'])
 hr=union(basep)
 prefix=o0['checkpoints'][:3] if mode in ('R2-09','R3-01','R3-02') else []
 if mode=='R3-02':rr.update(status='UNKNOWN',evidence_verified=False,evidence=None,observed_at=None,valid_until=None)
 if mode=='R2-10b':
  basep['verified']=False;next(x for x in basep['groups'] if x['id']=='src')['basis_sha256']=calc(d0,o0,None,'1.1.0')['group']['src']
 auth(d,o,hr,label,prefix,verified=mode not in ('R2-10b','R3-01','R2-02-unverified-auth'))
 b=seal(d,o,hr,label,prefix)
 if mode=='R2-10':basep['version']='1.1.0'
 r=run(label,d,o,expected,aliases)
 return d,o,b,r
def main():
 d0,o0,b0,live,keep,mem0=initial('base')
 r0=run('base',d0,o0,dict(disposition='READY_FOR_DISPOSAL',destructive_action=False),['A03-R1/base'])
 assert r0['disposition']=='READY_FOR_DISPOSAL'
 expected={c['id']:c['expected'] for c in E['controls']}
 positives={}
 for c in E['controls']:
  i=c['id']
  if i=='R2-11':continue
  aliases={'R2-09':['A03-R1/R3-03'],'R2-10':['A03-R1/X-prior-version']}.get(i,[])
  positives[i]=successor(i,d0,o0,b0,r0,mem0,i,expected[i],aliases)
 successor('R2-02-unverified-auth',d0,o0,b0,r0,mem0,'R2-02-unverified-auth',dict(disposition='BLOCKED',required_reasons=['DEPENDENCY_UNRESOLVED','EVIDENCE_CONFLICT','EVIDENCE_MISSING']))
 # Carry full actual result from positive revision 2 into revision 3.
 d,o,b,r=copy.deepcopy(positives['R2-01']);dd=copy.deepcopy(d);dd['revision']=3
 p=prior_actual('R2-01',d,o,r);p['new_removed_history']=acquire(p,[],'R2-11');o['prior']=p
 o['successor']=dict(scope_sha256=H(dd['scope']),prior_declaration_sha256=H(d),successor_declaration_sha256=H(dd),affected_group_ids=[],removed_group_ids=[],authorization=None,authorization_verified=True,historical_registry_sha256=None,nominations_sha256=None,removed_resolutions=[],eligible_prior_receipts=[])
 material(dd,o,'R2-11',{k:v for k,v in RAW.items() if not k.startswith('evidence/')},o0['manifests'][0]['evidence']);hr=union(p);auth(dd,o,hr,'R2-11');seal(dd,o,hr,'R2-11');run('R2-11',dd,o,expected['R2-11'])
 successor('R3-01',d0,o0,b0,r0,mem0,'R3-01',dict(disposition='INDETERMINATE',required_reason='EVIDENCE_MISSING',reusable_checkpoint_stages=[]))
 successor('R3-02',d0,o0,b0,r0,mem0,'R3-02',dict(disposition='INDETERMINATE',required_reason='EXCEPTION_UNRESOLVED',reusable_checkpoint_stages=[]))
 # Additional direct version and same-declaration prior controls.
 d,o=copy.deepcopy(d0),copy.deepcopy(o0);d['version']='1.1.0';run('X-version',d,o,dict(disposition='INDETERMINATE',required_reason='INPUT_INVALID'))
 d,o=copy.deepcopy(d0),copy.deepcopy(o0);p=prior_actual('base',d0,o0,r0);p['groups']=[];o['prior']=p;run('X-prior-incomplete-set',d,o,dict(disposition='BLOCKED',required_reason='DECLARATION_CONFLICT'))
 # Manifest substitutions from actual differently packaged identical members, same scope/declaration.
 for dep,lab in ((False,'R1-01'),(True,'R1-02')):
  d,o,b,old,ret,mm=initial(lab+'-baseline',dependent=dep)
  rr=run('R1-02-control' if dep else lab+'-baseline',d,o,dict(disposition='READY_FOR_DISPOSAL'))
  p=prior_actual('R1-02-control' if dep else lab+'-baseline',d,o,rr);oo=copy.deepcopy(o);oo['prior']=p
  m=oo['manifests'][0];m['evidence']=proof(lab+'/substituted-manifest',dict(slot=m['slot'],entries=m['entries'],new_wrapper=True))
  expected_ids=['out','work'] if dep else ['work'];reuse=['qa','src'] if dep else ['out','qa','src']
  run(lab,d,oo,dict(disposition='INDETERMINATE',required_reason='EVIDENCE_STALE',invalidated_groups=expected_ids,reusable_group_bases=reuse))
 # Chain and uncertain effect controls.
 d,o=copy.deepcopy(d0),copy.deepcopy(o0);o['checkpoints'][3]['previous_receipt_sha256']='0'*64
 run('X-chain-conflict',d,o,dict(disposition='BLOCKED',required_reason='CHECKPOINT_CONFLICT'))
 d,o=copy.deepcopy(d0),copy.deepcopy(o0)
 # Actual process creates a marker outside candidate then exits nonzero; effect is not replayed.
 marker=ROOT/'workspaces'/'uncertain-marker.txt'
 proc=subprocess.run([sys.executable,'-B','-c','from pathlib import Path;import sys;Path(sys.argv[1]).write_bytes(b"effect");sys.exit(17)',str(marker)],capture_output=True)
 assert proc.returncode==17 and marker.read_bytes()==b'effect'
 proof('V05/uncertain-process',dict(exit=proc.returncode,marker=pin(marker),stdout=proc.stdout.hex(),stderr=proc.stderr.hex(),replayed=False))
 o['execution']='INTERRUPTED';o['checks']=[a for a in o['checks'] if a['subject']!='$build'];seal(d,o,registry([]),'V05',prefix=o0['checkpoints'][:3],count=4,uncertain=True)
 run('V05',d,o,dict(disposition='INDETERMINATE',required_reason='EFFECT_UNCERTAIN',resume='HOLD_RECONCILE_EFFECT'))
 # Actual confirmed receipt prefix and resumed suffix.
 d,o=copy.deepcopy(d0),copy.deepcopy(o0);o['execution']='INTERRUPTED';o['checkpoints']=o['checkpoints'][:4];o['checks']=[a for a in o['checks'] if a['subject']!='$build']
 run('X-resume',d,o,dict(disposition='INDETERMINATE',required_reason='CHECKPOINT_INCOMPLETE',earliest_incomplete_stage=4,resume='RESUME_FIRST_INCOMPLETE'),['B01/05-before-resume'])
 resumed=copy.deepcopy(o0);seal(d,resumed,registry([]),'B01-05-resumed',prefix=o['checkpoints']);run('B01-05-after',d,resumed,dict(disposition='READY_FOR_DISPOSAL'),['B01/05-after-resume'])
 # Cross-scope prior and actual source/product increment preserving original snapshots.
 d,o,b,old,ret,mm=initial('increment',mutable=True);rr=run('B01-03-before',d,o,dict(disposition='READY_FOR_DISPOSAL'),['B01/03-before'])
 p=prior_actual('B01-03-before',d,o,rr);oo=copy.deepcopy(o);oo['prior']=p;raw=dict(RAW);raw['src/main.txt']=raw['out/app.txt']=b'hello changed\n'
 material(d,oo,'increment-changed',raw,o['manifests'][0]['evidence'])
 drift=copy.deepcopy(oo);drift['checks']=copy.deepcopy(o['checks']);drift['checkpoints']=copy.deepcopy(o['checkpoints'])
 run('B01-03-drift',d,drift,dict(disposition='INDETERMINATE',required_reason='EVIDENCE_STALE',invalidated_groups=['out','src']),['B01/03-drift'])
 seal(d,oo,registry([]),'increment-changed');run('B01-03-reverified',d,oo,dict(disposition='READY_FOR_DISPOSAL',invalidated_groups=['out','src']),['B01/03-reverified'])
 d,o=copy.deepcopy(d0),copy.deepcopy(o0);o['prior']=p
 run('B01-02-cross-scope-prior',d,o,dict(disposition='BLOCKED',required_reason='SCOPE_MISMATCH'),['B01/02-cross-scope-prior'])
 # Actual existing FI and receipt composition, independently preserved.
 x=old_harness.composition();x['aliases']=['A03-R1/actual-fi-composition','B01/01-completed'];RESULTS.append(x)
 # All native proof pins referenced from actual inputs are readable and byte identical.
 checked=set()
 def visit(x):
  if isinstance(x,dict):
   if set(x)=={'locator','bytes','sha256'}:
    p=ROOT/x['locator']
    if p.is_file():
     assert (p.stat().st_size,sha(p.read_bytes()))==(x['bytes'],x['sha256']),(x,p);checked.add(x['locator'])
   for y in x.values():visit(y)
  elif isinstance(x,list):
   for y in x:visit(y)
 for path in sorted(ROOT.rglob('*.json')):
  if path.name not in ('all-results.json','runtime.json') and ('workspaces' not in path.relative_to(ROOT).parts) and ('candidate' not in path.relative_to(ROOT).parts) and ('recovered' not in path.relative_to(ROOT).parts):visit(json.loads(path.read_bytes()))
 write(ROOT/'all-results.json',RESULTS);write(ROOT/'runtime.json',dict(os=platform.platform(),python=platform.python_version(),machine=platform.machine(),run_id=os.getenv('GITHUB_RUN_ID'),sha=os.getenv('GITHUB_SHA'),image=os.getenv('ImageVersion'),checked_pins=len(checked),cases=len(RESULTS)))
 write(ROOT/'MEMBERS.json',{p.relative_to(ROOT).as_posix():dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes())) for p in sorted(ROOT.rglob('*')) if p.is_file() and p.name!='MEMBERS.json'})
 print(json.dumps([dict(case=r['case'],status=r['status'],codes=r['actual_reason_codes'],errors=r['errors']) for r in RESULTS]));return 0 if all(x['status']=='PASS' for x in RESULTS) else 1
if __name__=='__main__':raise SystemExit(main())
