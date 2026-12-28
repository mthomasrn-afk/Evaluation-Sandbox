#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Disclosed engineering harness; synthetic data only, not independent oracle."""
import collections,copy,datetime,hashlib,json,os,platform,shutil,stat,subprocess,sys,tempfile,urllib.request,zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=Path(os.environ.get('RUNNER_TEMP',tempfile.gettempdir()))/'sf-alm-01-a03-r1-evidence'
ROOT.mkdir(parents=True,exist_ok=True)
def CJ(x):return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')
def sha(b):return hashlib.sha256(b).hexdigest()
def H(x):return sha(CJ(x))
def write(p,x):
 p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(CJ(x)+b'\n');return p
def pin(p,loc=None):return dict(locator=loc or str(p),bytes=p.stat().st_size,sha256=sha(p.read_bytes()))
def copy_patch(b,ops):
 b=copy.deepcopy(b)
 for op in ops:
  t=b;p=op['pointer'].split('/')[1:]
  for k in p[:-1]:t=t[int(k)] if isinstance(t,list) else t[k]
  if isinstance(t,list):t[int(p[-1])]=op['value']
  else:t[p[-1]]=op['value']
 return b
def snap(p):
 return [(x.relative_to(p).as_posix(),x.is_dir(),None if x.is_dir() else sha(x.read_bytes())) for x in sorted(p.rglob('*'))]
def invoke(i,d,o,expect,raw=None,source=None):
 dir=ROOT/'cases'/i;dir.mkdir(parents=True,exist_ok=True)
 a=write(dir/'declaration.json',d);b=write(dir/'observations.json',o)
 if raw is not None:a.write_bytes(raw)
 before=snap(dir);cmd=[sys.executable,'-B',str(HERE/'reconcile.py'),'--declaration',str(a),'--observations',str(b)]
 runs=[subprocess.run(cmd,cwd=dir,capture_output=True) for _ in range(2)]
 after=snap(dir);same=runs[0].stdout==runs[1].stdout and runs[0].returncode==runs[1].returncode
 no_write=before==after; r=json.loads(runs[0].stdout) if runs[0].stdout else {}
 codes={x['code'] for x in r.get('reasons',[])}; errors=[]
 if r.get('disposition')!=expect['disposition']:errors.append('disposition')
 for key in ('required_reason','also_indeterminate'):
  if key in expect and expect[key] not in codes:errors.append(key)
 for key in ('resume','changed_groups','invalidated_groups','earliest_incomplete_stage','destructive_action'):
  if key in expect and expect[key]!=r.get(key):errors.append(key)
 if 'reusable_group_bases' in expect:
  prior={x['id']:x for x in o['prior']['groups']}
  reuse=sorted(x['id'] for x in r.get('groups',[]) if x['id'] in prior and x['basis_sha256'] is not None and x['basis_sha256']==prior[x['id']]['basis_sha256'] and x['local_basis_sha256']==prior[x['id']]['local_basis_sha256'])
  if reuse!=expect['reusable_group_bases']:errors.append('reusable_group_bases')
 if 'reusable_checkpoint_stages' in expect:
  # Output schema has no reused-stage list: observe completed readiness and literal exact old prefix.
  old=[x['stage'] for x in o['checkpoints'] if x['declaration_sha256']!=o['declaration_sha256']]
  if expect['reusable_checkpoint_stages']:
   if r.get('disposition')!='READY_FOR_DISPOSAL' or old!=expect['reusable_checkpoint_stages']:errors.append('reused-prefix')
  elif r.get('disposition')=='READY_FOR_DISPOSAL' or r.get('earliest_incomplete_stage')!=0:errors.append('unauthorized-prefix')
 expected_exit=2 if expect.get('required_reason')=='INPUT_INVALID' else 0
 if runs[0].returncode!=expected_exit:errors.append('exit')
 if not same:errors.append('repeatability')
 if not no_write:errors.append('write')
 if r.get('destructive_action') is not False:errors.append('destructive_action')
 (dir/'actual.json').write_bytes(runs[0].stdout)
 (dir/'stderr.txt').write_bytes(runs[0].stderr)
 write(dir/'receipt.json',dict(case=i,expected=expect,actual=r,exit=runs[0].returncode,repeat_byte_equal=same,read_only_snapshot_equal=no_write,errors=errors,before=before,after=after))
 return dict(case=i,expected=expect,actual_disposition=r.get('disposition'),actual_reason_codes=sorted(codes),actual_invalidated_groups=r.get('invalidated_groups'),exit=runs[0].returncode,repeat_byte_equal=same,read_only_snapshot_equal=no_write,status='PASS' if not errors else 'FAIL',errors=errors)
def controls():
 e=json.loads((HERE/'Examples.json').read_bytes());b=e['base']
 cases=[('base',b)]+[(v['id'],dict(copy_patch(b,v['replace']),expected=v['expected'])) for v in e['variants']]+[(v['id'],v) for v in e['r1_controls']]
 output=[invoke(i,a['declaration'],a['observations'],a['expected']) for i,a in cases]
 def test(i,edit,dis,reason,extra=None,raw=None):
  a=copy.deepcopy(b);edit(a)
  expected=dict(disposition=dis,required_reason=reason,**(extra or {}))
  output.append(invoke(i,a['declaration'],a['observations'],expected,raw))
 test('X-version',lambda a:a['declaration'].update(version='1.0.0'),'INDETERMINATE','INPUT_INVALID')
 test('X-prior-version',lambda a:a['observations'].update(prior=dict(version='1.0.0',scope_sha256=a['observations']['scope_sha256'],declaration_sha256=a['observations']['declaration_sha256'],declaration_revision=1,groups=[],verified=True,result=a['observations']['inventory']['evidence'])),'INDETERMINATE','INPUT_INVALID')
 test('X-duplicate-json',lambda a:None,'INDETERMINATE','INPUT_INVALID',raw=b'{"version":"1.1.0","version":"1.1.0"}')
 test('X-float',lambda a:a['declaration'].update(freshness_seconds=1.5),'INDETERMINATE','INPUT_INVALID')
 test('X-unknown-role',lambda a:a['declaration']['groups'][0].update(role='UNRECOGNIZED'),'INDETERMINATE','INPUT_INVALID')
 def add(a,path,kind='FILE'):
  i=a['observations']['inventory'];i['entries'].append(dict(path=path,kind=kind,bytes=1 if kind=='FILE' else None,sha256=sha(b'x') if kind=='FILE' else None));i['entry_count']+=1
 test('X-hidden',lambda a:add(a,'.secret'),'BLOCKED','UNEXPECTED_MEMBER')
 test('X-case-alias',lambda a:add(a,'SRC/main.txt'),'BLOCKED','PATH_UNSAFE')
 test('X-reserved',lambda a:add(a,'CON.txt'),'BLOCKED','PATH_UNSAFE')
 test('X-link-type',lambda a:add(a,'work/link','LINK'),'BLOCKED','LINK_OR_SPECIAL')
 test('X-unsafe-ancestor',lambda a:add(a,'src/main.txt/file'),'BLOCKED','PATH_UNSAFE')
 test('X-duplicate-ids',lambda a:a['declaration']['groups'].append(copy.deepcopy(a['declaration']['groups'][0])),'BLOCKED','DECLARATION_CONFLICT')
 def remove(a):
  i=a['observations']['inventory'];i['entries']=[x for x in i['entries'] if x['path']!='src/main.txt'];i['entry_count']-=1
 test('X-missing-source',remove,'BLOCKED','REQUIRED_MEMBER_MISSING')
 test('X-protected',lambda a:a['declaration']['protected_ids'].append('src'),'BLOCKED','PROTECTED_OBJECT')
 test('X-weakening',lambda a:a['declaration']['defaults'].append(dict(level='PROJECT',role='CONFIG',checks=[],treatment='DISPOSABLE')) or a['declaration']['groups'][0].update(role='CONFIG'),'BLOCKED','DECLARATION_CONFLICT')
 def cycle(a):
  a['declaration']['groups'][0]['depends_on'].append('out');a['observations']['dependencies']['edges'].append(dict(consumer='src',target='out',target_identity=a['observations']['checks'][1]['custody']['readback_group_sha256']))
 test('X-cycle',cycle,'BLOCKED','DEPENDENCY_CYCLE')
 test('X-recovery-fail',lambda a:a['observations']['checks'][3]['recovery'].update(outcome='FAIL'),'BLOCKED','RECOVERY_FAILED')
 test('X-chain-conflict',lambda a:a['observations']['checkpoints'][3].update(previous_receipt_sha256='0'*64),'BLOCKED','CHECKPOINT_CONFLICT')
 test('X-scope-incomplete',lambda a:a['observations']['dependencies'].update(complete_inbound=False),'INDETERMINATE','DEPENDENCY_SCOPE_INCOMPLETE')
 test('X-scope-id-conflict',lambda a:a['observations']['dependencies'].update(scope_id='other-scope'),'BLOCKED','SCOPE_MISMATCH')
 def missing_dir(a):
  i=a['observations']['inventory'];i['entries']=[x for x in i['entries'] if x['path']!='src'];i['entry_count']-=1
 test('X-missing-ancestor',missing_dir,'INDETERMINATE','INVENTORY_INCOMPLETE')
 def bad_prior(a):
  o=a['observations'];o['prior']=dict(version='1.1.0',scope_sha256=o['scope_sha256'],declaration_sha256=o['declaration_sha256'],declaration_revision=1,verified=True,groups=[],result=o['inventory']['evidence'])
 test('X-prior-incomplete-set',bad_prior,'BLOCKED','DECLARATION_CONFLICT')
 # Ready prefix, all due groups have current matching checks. Missing only next and later receipts/closeout.
 def interrupted(a):
  o=a['observations'];o['execution']='INTERRUPTED';o['checkpoints']=o['checkpoints'][:4];o['checks']=[x for x in o['checks'] if x['subject']!='$build']
 test('X-resume',interrupted,'INDETERMINATE','CHECKPOINT_INCOMPLETE',{'earliest_incomplete_stage':4,'resume':'RESUME_FIRST_INCOMPLETE'})
 return output

def composition():
 # This is a trusted synthetic adapter witness, not a general inventory, custody or authority engine.
 dir=ROOT/'composition';dir.mkdir(exist_ok=True)
 commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=HERE,text=True).strip()
 repo=os.environ.get('GITHUB_REPOSITORY','mthomasrn-afk/Evaluation-Sandbox')
 raw='https://raw.githubusercontent.com/'+repo+'/'+commit+'/alm/synthetic-source.txt'
 parent_url='https://raw.githubusercontent.com/mthomasrn-afk/Software-Factory/eeff88b4d701634b754bae4f36abfd61bb9809e1/Factory_Inspect_v0.1.2.zip'
 blob=urllib.request.urlopen(parent_url,timeout=60).read()
 assert sha(blob)=='b9117989c392bc23b5b05f200bc24da7dd955f334e5874f739e2470f10921059'
 parent=dir/'parent.zip';parent.write_bytes(blob)
 with zipfile.ZipFile(parent) as z:
  assert z.testzip() is None
  fi=dir/'factory_inspect.py';fi.write_bytes(z.read('Factory_Inspect_v0.1.2/factory_inspect.py'))
 original=dir/'candidate';recovered=dir/'recovered';recovered.mkdir()
 assert not original.exists()
 remote=urllib.request.urlopen(raw,timeout=60).read()
 committed=(HERE/'synthetic-source.txt').read_bytes()
 assert remote==committed
 (recovered/'source.txt').write_bytes(remote)
 assert sha((recovered/'source.txt').read_bytes())==sha(committed)
 origin=(original/'src');origin.mkdir(parents=True);(origin/'source.txt').write_bytes(committed)
 def fi_run(args,path):
  r=subprocess.run([sys.executable,'-B',str(fi),*args],capture_output=True,check=True)
  path.write_bytes(r.stdout);x=json.loads(r.stdout);assert x['ok'];return x
 iv=fi_run(['inventory','-p',str(original),'--include-hidden','--max-entries','10'],dir/'fi-inventory.json')
 hh=fi_run(['hash','-p',str(original),'--include-hidden'],dir/'fi-hash.json')
 # File-only FI returns; independent exact synthetic no-follow node enumeration, including directories and hidden.
 nodes=[]
 for x in sorted(original.rglob('*')):
  st=x.lstat();assert not x.is_symlink() and not (getattr(st,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0))
  nodes.append(dict(path=x.relative_to(original).as_posix(),kind='DIR' if x.is_dir() else 'FILE',bytes=None if x.is_dir() else st.st_size,sha256=None if x.is_dir() else sha(x.read_bytes())))
 assert iv['data']['file_count']==1 and hh['data']['files']==[dict(path='src/source.txt',size=len(remote),sha256=sha(remote))]
 assert {x['path'] for x in nodes}=={'src','src/source.txt'}
 now=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0);ts=now.strftime('%Y-%m-%dT%H:%M:%SZ');until=(now+datetime.timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
 auth=pin(HERE/'synthetic-authority.txt','git:'+commit+':alm/synthetic-authority.txt')
 group=dict(id='src',role='SOURCE',root='src',stage=1,membership=dict(mode='EXACT',min=1,max=1,members=[dict(path='source.txt',kind='FILE',bytes=len(remote),sha256=sha(remote))],manifest_slot=None),override=None,depends_on=[],recovery_policy='EXACT')
 d=dict(kind='lifecycle-declaration',version='1.2.0',scope=dict(project_id='SYN-ALM',build_id='native-smoke',cleanroom_id='synthetic',cleanroom_locator=str(original),platform='windows-x64' if os.name=='nt' else 'linux-x64',authority=auth,dependency_scope_id='synthetic-scope'),revision=1,freshness_seconds=600,defaults=[dict(level='TEMPLATE',role='SOURCE',checks=['RECOVERY'])],groups=[group],protected_ids=[],build_checks=['CONTINUITY'])
 dp=dict(scope_id='synthetic-scope',projects=['SYN-ALM'],complete_inbound=True,complete_outbound=True,complete_protected=True,external=[],edges=[],unresolved=[])
 scope=H(d['scope']);decl=H(d);D=dict(dp,protected_ids=[])
 # Independently calculate the three direct formula projections for this one literal group.
 member=dict(path='source.txt',kind='FILE',bytes=len(remote),sha256=sha(remote));ih=H([member])
 g=dict(id='src',role='SOURCE',root='src',stage=1,membership=group['membership'],recovery_policy='EXACT',treatment='RETAIN',required_checks=['CUSTODY','IDENTITY','RECOVERY'],depends_on=[],adjudication=None)
 local=H(dict(basis_version='1.2.0',scope_sha256=scope,group=g,inventory_sha256=ih,manifest=None))
 basis=H(dict(basis_version='1.2.0',scope_sha256=scope,local=[dict(id='src',local_basis_sha256=local)],edges=[],external=[],scope={k:D[k] for k in ('scope_id','projects','complete_inbound','complete_outbound','complete_protected','unresolved','protected_ids')}))
 build=H(dict(basis_version='1.2.0',scope_sha256=scope,declaration_sha256=decl,groups=[dict(id='src',basis_sha256=basis)],dependencies=D,execution='COMPLETED',successor=None,history=dict(registry=dict(records=[],registry_sha256=H([]),complete=True,verified=True),prior_result=None,new_removed_evidence=None)))
 proof=write(dir/'inventory-witness.json',dict(nodes=nodes,fi_inventory=pin(dir/'fi-inventory.json'),fi_hash=pin(dir/'fi-hash.json'),explicit_no_follow=True,scope='exact synthetic tree; not general FI directory completeness'))
 ds=write(dir/'dependency-witness.json',dict(scope=dp,only_synthetic=True,no_external_consumer=True))
 cu=write(dir/'custody-witness.json',dict(public_commit=commit,public_url=raw,verified_byte_count=len(remote),verified_sha256=sha(remote),outside_candidate=True,retained_git_commit=True,bounded_to_retained_branch=True))
 re=write(dir/'recovery-witness.json',dict(original_absent_before_recovery=True,isolated_fresh_workspace=True,source=raw,exact_sha256=sha((recovered/'source.txt').read_bytes()),declared_input_only=True,offline=False))
 authority=write(dir/'authority-witness.json',dict(synthetic=True,repo=repo,commit=commit,authority_pin=auth))
 decpath=write(dir/'declaration.json',d)
 # Emit actual scoped stage receipts with existing FBEP top-level fields. Full independent frozen-schema readback occurs in coordinator H4.
 stages=['FBEP-0-AUTHORITY','FBEP-1-INPUTS','FBEP-2-BUILD','FBEP-3-VALIDATION','FBEP-4-ACCEPTANCE','FBEP-5-LEARNING-FOLD','FBEP-6-CLOSEOUT-CONTINUITY']
 evidence=[authority,decpath,dir/'fi-inventory.json',proof,cu,re,ds]
 cps=[];prev=None
 for s,stage in enumerate(stages):
  # Each stage documents an actual synthetic observation; no product acceptance or authority grant.
  binding=[] if s==0 else [dict(group_id='src',basis_sha256=basis)]
  er=pin(evidence[s]);receipt=dict(schema_version='1.0.0',pattern_id='PROJ0072-FBEP-001',build_id='native-smoke',stage_id=stage,stage_sequence=s,status='COMPLETED',authority=dict(project_id='SYN-ALM',authority_state='RECOVERED',operation_authority_ref=auth['locator']),inputs=[dict(name='lifecycle declaration',identity=pin(decpath)['sha256'],locator=str(decpath),lifecycle_group_contract=dict(version='1.2.0',declaration_sha256=decl))],outputs=[dict(name='stage observation',identity=er['sha256'],locator=er['locator'],lifecycle=dict(scope_sha256=scope,declaration_sha256=decl,group_bindings=binding,previous_receipt_sha256=prev))],evidence=dict(external_run_ids=[os.environ.get('GITHUB_RUN_ID','local-synthetic')],evidence_locators=[er['locator']],raw_logs_retained_external=False,lifecycle_evidence=[er]),disposition=dict(value='SYNTHETIC_OBSERVED',basis='Narrow actual synthetic witness, no production acceptance'),resume=dict(completed_stage=stage,next_stage=stages[s+1] if s<6 else None,replay_required=False),conversation_summary='Synthetic stage observation with verified source and independently read back pinned public bytes.')
  rp=write(dir/f'fbep-{s}.json',receipt);p=pin(rp)
  assert json.loads(rp.read_bytes())==receipt and p['sha256']==sha(rp.read_bytes())
  cps.append(dict(stage=s,attempt='native-smoke',receipt=p,previous_receipt_sha256=prev,scope_sha256=scope,declaration_sha256=decl,status='COMPLETED',effect='CONFIRMED',bindings=binding,manifest_bindings=[],adjudication=None,receipt_verified=True));prev=p['sha256']
 cont=write(dir/'continuity-witness.json',dict(source_pin=pin(cu),recovery_pin=pin(re),dependency_scope_pin=pin(ds),stage_receipt_pins=[x['receipt'] for x in cps],necessary_source_available=True))
 def row(kind,p,custody=None,recovery=None):
  return dict(subject='$build' if kind=='CONTINUITY' else 'src',kind=kind,basis_sha256=build if kind=='CONTINUITY' else basis,status='PASS',observed_at=ts,valid_until=until,evidence=pin(p),custody=custody,recovery=recovery,delivery=None)
 o=dict(kind='lifecycle-observations',version='1.2.0',scope_sha256=scope,declaration_sha256=decl,as_of=ts,execution='COMPLETED',inventory=dict(scope_sha256=scope,observed_at=ts,complete=True,hidden_included=True,links_not_followed=True,entry_count=len(nodes),errors=[],entries=nodes,evidence=pin(proof)),manifests=[],dependencies=dict(dp,evidence=pin(ds),observed_at=ts,valid_until=until),checkpoints=cps,prior=None,successor=None,checks=[row('CUSTODY',cu,custody=dict(location=raw,outside_cleanroom=True,durable=True,readback_group_sha256=ih)),row('RECOVERY',re,recovery=dict(fresh_isolated=True,original_unavailable=True,offline_required=False,offline_proven=None,declared_inputs_only=True,criterion='EXACT',outcome='PASS')),row('CONTINUITY',cont)])
 res=invoke('actual-fi-composition',d,o,dict(disposition='READY_FOR_DISPOSAL',destructive_action=False,earliest_incomplete_stage=None,resume='NONE'))
 assert sha((origin/'source.txt').read_bytes())==sha(remote) and sha((recovered/'source.txt').read_bytes())==sha(remote)
 # Separately pinned closeout result reference. Do not rewrite stage6 or create circular identity.
 result_path=ROOT/'cases'/'actual-fi-composition'/'actual.json'
 rev=dict(receipt);rev['outputs']=list(receipt['outputs'])+[dict(name='lifecycle reconciliation',identity=pin(result_path)['sha256'],locator=str(result_path),lifecycle=dict(scope_sha256=scope,declaration_sha256=decl,disposition=res['actual_disposition'],earliest_incomplete_stage=None))]
 rev['evidence']=dict(receipt['evidence'],lifecycle_evidence=[*receipt['evidence']['lifecycle_evidence'],pin(dir/'fbep-6.json'),pin(result_path)])
 write(dir/'fbep-6-result-reference.json',rev)
 write(dir/'composition-summary.json',dict(parent_sha256=sha(blob),parent_url=parent_url,commit=commit,source_uri=raw,source_sha256=sha(remote),inventory_count=len(nodes),actual_readback=True,independent_recovery=True,receipt_schema_identity='869536cfbfe7a5f72be44325344f5c40ad319552bb4b2b870895b391b64cbd62',result=res,limitation='bounded synthetic source durable public commit while retained; no OS isolation/offline requirement; schema verified post-run'))
 return res
def main():
 rt=dict(os=platform.platform(),system=platform.system(),architecture=platform.machine(),python=platform.python_version(),executable=sys.executable,runner_os=os.environ.get('RUNNER_OS'),runner_arch=os.environ.get('RUNNER_ARCH'),image=os.environ.get('ImageOS'),image_version=os.environ.get('ImageVersion'),run_id=os.environ.get('GITHUB_RUN_ID'),sha=os.environ.get('GITHUB_SHA'))
 write(ROOT/'runtime.json',rt)
 assert platform.python_version()=='3.12.10',rt
 out=controls();write(ROOT/'disclosed-results.json',out)
 try:out.append(composition())
 except Exception as ex:
  write(ROOT/'composition-failure.json',dict(type=type(ex).__name__,message=str(ex)))
  out.append(dict(case='actual-fi-composition',status='FAIL',errors=[str(ex)]))
 write(ROOT/'all-results.json',out)
 print(json.dumps(dict(count=len(out),status_counts=collections.Counter(x['status'] for x in out),failures=[x for x in out if x['status']!='PASS']),sort_keys=True))
 return 0 if all(x['status']=='PASS' for x in out) else 1
if __name__=='__main__':raise SystemExit(main())
