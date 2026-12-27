# SPDX-License-Identifier: GPL-3.0-only
"""B01 independent functional scenario harness. Does not import or modify candidate."""
import copy,datetime,hashlib,json,os,platform,stat,subprocess,sys,urllib.request,zipfile
from pathlib import Path
BASE=Path(__file__).resolve().parent; CORE=BASE.parent/'alm/reconcile.py'
ROOT=Path(os.environ['RUNNER_TEMP'])/'sf-alm-01-b01-evidence';ROOT.mkdir()
CANDIDATE='5c335b012a3041c9b21bd8cf1750fada5b5fb59f5e5cff45675b54cfa09dd274'
PLAN='d62b3e6a04387160c39d3981c02957d2588e36fc055f9df926b54e6b2c5ea167'
FP='82b2ebb9400bb1f62da1e9f5e78fb962b346df68922ce0ca63f2fd772d820607'
GIT=os.environ['GITHUB_SHA']; REPO=os.environ['GITHUB_REPOSITORY']; OS='windows-x64' if os.name=='nt' else 'linux-x64'
def cj(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
def hashb(b):return hashlib.sha256(b).hexdigest()
def H(x):return hashb(cj(x))
def sha(p):return hashb(p.read_bytes())
def wr(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(cj(x)+b'\n');return p
def pin(p,locator=None):return dict(locator=locator or str(p),bytes=p.stat().st_size,sha256=sha(p))
def run(args,cwd=None):
 p=subprocess.run(args,cwd=cwd,capture_output=True,timeout=90)
 return p
def snapshot(p):
 out=[]
 for x in sorted(p.rglob('*')):
  st=x.lstat()
  assert not x.is_symlink() and not(getattr(st,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0))
  out.append(dict(path=x.relative_to(p).as_posix(),kind='DIR' if x.is_dir() else 'FILE',bytes=None if x.is_dir() else st.st_size,sha256=None if x.is_dir() else sha(x)))
 return out
def fetch(url):return urllib.request.urlopen(url,timeout=60).read()
assert sha(CORE)==CANDIDATE and sha(BASE/'scenarios.json')==PLAN and sha(BASE/'fixture-pins.json')==FP
assert platform.python_version()=='3.12.10'
plan=json.loads((BASE/'scenarios.json').read_text()); EXPECT={c['id']:dict(c,scenario=s['id']) for s in plan['scenarios'] for c in s['cases']}
fixture_pins=json.loads((BASE/'fixture-pins.json').read_text()); remote={};readback=ROOT/'retained';readback.mkdir()
for n,meta in fixture_pins.items():
 url='https://raw.githubusercontent.com/'+REPO+'/'+GIT+'/b01/fixtures/'+n
 b=fetch(url);assert len(b)==meta['bytes'] and hashb(b)==meta['sha256'] and b==(BASE/'fixtures'/n).read_bytes()
 p=readback/n;p.write_bytes(b);remote[n]=dict(pin=pin(p,url),local=str(p))
wr(ROOT/'retained-readback.json',remote)
url='https://raw.githubusercontent.com/mthomasrn-afk/Software-Factory/eeff88b4d701634b754bae4f36abfd61bb9809e1/Factory_Inspect_v0.1.2.zip'
b=fetch(url);assert hashb(b)=='b9117989c392bc23b5b05f200bc24da7dd955f334e5874f739e2470f10921059'
parent=ROOT/'Factory_Inspect.zip';parent.write_bytes(b)
with zipfile.ZipFile(parent) as z:
 assert z.testzip() is None
 FI=ROOT/'factory_inspect.py';FI.write_bytes(z.read('Factory_Inspect_v0.1.2/factory_inspect.py'))
wr(ROOT/'runtime.json',dict(os=platform.platform(),python=platform.python_version(),arch=platform.machine(),image=os.environ.get('ImageOS'),image_version=os.environ.get('ImageVersion'),runner_os=os.environ.get('RUNNER_OS'),executable=sys.executable,run_id=os.environ.get('GITHUB_RUN_ID'),commit=GIT,candidate=sha(CORE),plan=PLAN,fixture_pins=FP,parent=pin(parent,url)))
ts=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0);NOW=ts.strftime('%Y-%m-%dT%H:%M:%SZ');END=(ts+datetime.timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
ROLES={'SOURCE':('RETAIN',['CUSTODY']),'ACCEPTED_PRODUCT':('REVIEW',['QUALIFICATION']),'QUALIFICATION':('RETAIN',['CUSTODY','QUALIFICATION']),'ADVERSE':('RETAIN',['CUSTODY','ADVERSE_PRESERVATION']),'INTERMEDIATE':('DISPOSABLE',[]),'TRANSPORT':('DELIVERY_PENDING',['DELIVERY']),'ROUTINE_LOG':('DISPOSABLE',[])}
def group(i,role,stage,files,*,manifest=False,depends=(),recovery='NONE',override=None):
 return dict(id=i,role=role,root=i,stage=stage,membership=dict(mode='MANIFEST' if manifest else 'EXACT',min=len(files),max=len(files),members=[] if manifest else [dict(path=n,kind='FILE') for n in files],manifest_slot=i+'-sealed' if manifest else None),override=override,depends_on=list(depends),recovery_policy=recovery)
def ex(n,id,project='SYN-B01',durable=True,state='VERIFIED'):
 p=remote[n]['pin']
 if state=='UNKNOWN':
  e=wr(ROOT/f'{id}-unverified-promotion.json',dict(state='UNKNOWN',per_case_delivery_verification=False,scope='destination promotion not established in this observation'))
  return dict(id=id,project_id=project,identity=None,location=None,inside_cleanroom=None,state=state,durable=None,observed_at=NOW,valid_until=END,evidence=pin(e))
 return dict(id=id,project_id=project,identity=p['sha256'],location=p['locator'],inside_cleanroom=False,state=state,durable=durable,observed_at=NOW,valid_until=END,evidence=pin(ROOT/'retained-readback.json'))
def fp(n):return Path(remote[n]['local'])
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
  local[i]=H(dict(basis_version='1.1.0',scope_sha256=scope,group=cfg[i],inventory_sha256=ih[i],manifest=M.get(i)))
 # local target identities must already be populated by adapter from actual observation
 D={k:dp[k] for k in ('scope_id','complete_inbound','complete_outbound','complete_protected')}
 D.update(projects=sorted(dp['projects']),external=sorted([{k:v for k,v in a.items() if k not in ('observed_at','valid_until','evidence')} for a in dp['external']],key=lambda a:a['id']),edges=ed,unresolved=sorted(dp['unresolved']),protected_ids=sorted(d['protected_ids']))
 bs={}
 for i in ids:
  R=reach(i);E=[a for a in ed if a['consumer'] in R or a['target'] in R];ends={k for a in E for k in (a['consumer'],a['target'])}
  bs[i]=H(dict(basis_version='1.1.0',scope_sha256=scope,local=[dict(id=j,local_basis_sha256=local[j]) for j in sorted(R&ids)],edges=E,external=[a for a in D['external'] if a['id'] in R|ends],scope={k:D[k] for k in ('scope_id','projects','complete_inbound','complete_outbound','complete_protected','unresolved','protected_ids')}))
 build=H(dict(basis_version='1.1.0',scope_sha256=scope,declaration_sha256=H(d),groups=[dict(id=i,basis_sha256=bs[i]) for i in sorted(ids)],dependencies=D,execution=o['execution'],successor=o['successor']))
 return cfg,ih,local,bs,build,M
def file_bytes(n):return fp(n).read_bytes()
def actual_qualify(p,n):
 # actual native independent literal operation, not a claim of public product qualification
 assert p.read_bytes()==file_bytes(n)
 if n=='qualification.txt':assert 2+3==5 and p.read_text().strip()=='qualification fixture 2+3=5'
 return dict(actual_sha=sha(p),expected_sha=remote[n]['pin']['sha256'],matched=True)
STAGES=['FBEP-0-AUTHORITY','FBEP-1-INPUTS','FBEP-2-BUILD','FBEP-3-VALIDATION','FBEP-4-ACCEPTANCE','FBEP-5-LEARNING-FOLD','FBEP-6-CLOSEOUT-CONTINUITY']
class Case:
 def __init__(self,name,project='SYN-B01',projects=None):
  self.name=name;self.root=ROOT/'workspaces'/name;self.root.mkdir(parents=True)
  self.candidate=self.root/'candidate';self.project=project;self.projects=projects or [project]
  self.custody={};self.rec={};self.actual={};self.d=None
 def recover(self,g,n,path):
  # Actual scoped recovery of synthetic source, before candidate original exists; B03 independent recovery not claimed.
  assert not self.candidate.exists()
  dst=self.root/'fresh-reconstruction'/g/path;dst.parent.mkdir(parents=True)
  dst.write_bytes(file_bytes(n));assert sha(dst)==remote[n]['pin']['sha256']
  self.rec[g]=wr(self.root/f'recovery-{g}.json',dict(original_candidate_absent=True,source=remote[n]['pin'],recovered=pin(dst),actual_exact_match=True,scope='B01 engineering witness, not independent cold recovery'))
 def put(self,g,n,path=None,transform=False):
  p=self.candidate/g/(path or n);p.parent.mkdir(parents=True,exist_ok=True)
  if transform:
   src=self.candidate/'src'/'source.txt';p.write_bytes(src.read_bytes().upper())
  else:p.write_bytes(file_bytes(n))
  assert p.read_bytes()==file_bytes(n);self.custody.setdefault(g,{})[p.name]=n;self.actual[g]=actual_qualify(p,n)
  return p
 def set_decl(self,groups,defaults=(),protected=()):
  self.d=dict(kind='lifecycle-declaration',version='1.1.0',scope=dict(project_id=self.project,build_id=self.name,cleanroom_id=self.name,cleanroom_locator=str(self.candidate),platform=OS,authority=pin(BASE/'scenarios.json','git:'+GIT+':b01/scenarios.json'),dependency_scope_id=self.name+'-scope'),revision=1,freshness_seconds=600,defaults=list(defaults),groups=groups,protected_ids=list(protected),build_checks=['CONTINUITY'])
 def observe(self,label,execution='COMPLETED',external=(),extra_edges=(),stages=7,skip=(),uncertain=None,omit=(),prior=None,old=None,retain_prefix=None,reuse_manifests=None,invalid_skip=False):
  d=self.d;dir=self.root/'observations'/label;dir.mkdir(parents=True);self.candidate.mkdir(exist_ok=True)
  entries=snapshot(self.candidate);files=[a for a in entries if a['kind']=='FILE']
  for cmd in ('inventory','hash'):
   args=[sys.executable,'-B',str(FI),cmd,'-p',str(self.candidate),'--include-hidden'];r=run(args)
   assert r.returncode==0,(cmd,r.stderr);p=dir/f'fi-{cmd}.json';p.write_bytes(r.stdout);f=json.loads(r.stdout);assert f['ok']
   if cmd=='inventory':assert f['data']['file_count']==len(files) and {x['path']:x['size'] for x in f['data']['files']}=={a['path']:a['bytes'] for a in files}
   else:assert {x['path']:(x['size'],x['sha256']) for x in f['data']['files']}=={a['path']:(a['bytes'],a['sha256']) for a in files}
  iv=wr(dir/'inventory-proof.json',dict(entries=entries,fi_inventory=pin(dir/'fi-inventory.json'),fi_hash=pin(dir/'fi-hash.json'),no_follow=True,synthetic_scope=True))
  groupids={g['id'] for g in d['groups']};gm={g['id']:sorted([dict(a,path=a['path'][len(g['root'])+1:]) for a in entries if a['path'].startswith(g['root']+'/')],key=lambda a:a['path']) for g in d['groups']}
  man=[]
  for g in d['groups']:
   if g['membership']['mode']=='MANIFEST':
    m=dict(group_id=g['id'],slot=g['membership']['manifest_slot'],producer_stage=g['stage'],complete=True,entries=gm[g['id']])
    if reuse_manifests:
     old_m=next(x for x in reuse_manifests if x['group_id']==g['id'])
     assert {k:v for k,v in old_m.items() if k!='evidence'}==m
     assert sha(Path(old_m['evidence']['locator']))==old_m['evidence']['sha256']
     man.append(copy.deepcopy(old_m))
    else:
     p=wr(dir/f'{g["id"]}-manifest.json',m);man.append(dict(m,evidence=pin(p)))
  exm={x['id']:x for x in external}
  edges=[dict(consumer=g['id'],target=t,target_identity=H(gm[t]) if t in groupids else exm[t]['identity']) for g in d['groups'] for t in g['depends_on']]+list(extra_edges)
  ds=dict(scope_id=d['scope']['dependency_scope_id'],projects=self.projects,complete_inbound=True,complete_outbound=True,complete_protected=True,external=list(external),edges=edges,unresolved=[])
  depp=wr(dir/'dependency-proof.json',dict(ds,synthetic_projects=self.projects,explicit_protected=d['protected_ids']))
  o=dict(kind='lifecycle-observations',version='1.1.0',scope_sha256=H(d['scope']),declaration_sha256=H(d),as_of=NOW,execution=execution,inventory=dict(scope_sha256=H(d['scope']),observed_at=NOW,complete=True,hidden_included=True,links_not_followed=True,entry_count=len(entries),errors=[],entries=entries,evidence=pin(iv)),manifests=man,dependencies=dict(ds,evidence=pin(depp),observed_at=NOW,valid_until=END),checkpoints=[],checks=[],prior=prior,successor=None)
  cfg,ih,local,bs,build,M=facts_projection(d,o)
  # write exact immutable synthetic receipts. Each scope/stage explicitly references actual declaration/inventory/manifest/operation witnesses.
  dpath=wr(dir/'declaration.json',d);prev=None
  for s in range(stages):
   if retain_prefix and s<len(retain_prefix):cp=copy.deepcopy(retain_prefix[s]);o['checkpoints'].append(cp);prev=cp['receipt']['sha256'];continue
   bindings=[dict(group_id=g['id'],basis_sha256=bs[g['id']]) for g in sorted(d['groups'],key=lambda a:a['id']) if g['stage']<=s]
   mb=[M[i] for i,g in sorted({g['id']:g for g in d['groups']}.items()) if i in M and g['stage']==s]
   effect='UNCERTAIN' if s==uncertain else 'NONE' if s in skip else 'CONFIRMED';status='INDETERMINATE' if s==uncertain else 'SKIPPED_AUTHORIZED' if s in skip else 'COMPLETED'
   adjudication=pin(BASE/'scenarios.json','git:'+GIT+':b01/scenarios.json') if s in skip and not invalid_skip else None
   raw=dict(schema_version='1.0.0',pattern_id='PROJ0072-FBEP-001',build_id=self.name,stage_id=STAGES[s],stage_sequence=s,status='INDETERMINATE' if s==uncertain else 'COMPLETED',authority=dict(project_id=self.project,authority_state='RECOVERED',operation_authority_ref=d['scope']['authority']['locator']),inputs=[dict(name='synthetic declaration',identity=sha(dpath),locator=str(dpath),lifecycle_group_contract=dict(version='1.1.0',declaration_sha256=H(d)))],outputs=[dict(name='actual scoped observations',identity=sha(iv),locator=str(iv),lifecycle=dict(scope_sha256=H(d['scope']),declaration_sha256=H(d),group_bindings=bindings,manifest_bindings=mb,previous_receipt_sha256=prev,effect=effect,adjudication=adjudication))],evidence=dict(external_run_ids=[os.environ['GITHUB_RUN_ID']],evidence_locators=[str(iv),str(depp),str(self.root)],lifecycle_evidence=[pin(iv),pin(depp)]),disposition=dict(value=status,basis='B01 synthetic observed operation, no production acceptance or disposal authority'),resume=dict(completed_stage=STAGES[s],next_stage=STAGES[s+1] if s<6 else None,replay_required=False),conversation_summary='Synthetic functional scope: actual path inventory, pinned durable readbacks, explicit observation and effect. Normalized skip is an authorized no-production disposition, not successful product execution.')
   p=wr(dir/f'fbep-{s}.json',raw);cp=dict(stage=s,attempt=label,receipt=pin(p),previous_receipt_sha256=prev,scope_sha256=H(d['scope']),declaration_sha256=H(d),status=status,effect=effect,bindings=bindings,manifest_bindings=mb,adjudication=adjudication,receipt_verified=True)
   o['checkpoints'].append(cp);prev=sha(p)
  # Captured group verification backed by actual fixture readbacks and observed local identities.
  def row(i,k,p,custody=None,recovery=None,delivery=None,evidence=None):
   return dict(subject=i,kind=k,basis_sha256=build if i=='$build' else bs[i],status='PASS',observed_at=NOW,valid_until=END,evidence=evidence or pin(p),custody=custody,recovery=recovery,delivery=delivery)
  for g in d['groups']:
   i=g['id']
   for k in cfg[i]['required_checks']:
    if k=='IDENTITY' or (i,k) in omit:continue
    if k=='CUSTODY':
     cm=self.custody.get(i,{});assert set(cm)=={a['path'] for a in gm[i]}
     for a in gm[i]:assert a['sha256']==remote[cm[a['path']]]['pin']['sha256']
     p=wr(dir/f'{i}-custody.json',dict(group_id=i,members=gm[i],retained={n:remote[fn]['pin'] for n,fn in cm.items()},exact=True,durable_commit=GIT))
     o['checks'].append(row(i,k,p,custody=dict(location='https://github.com/'+REPO+'/tree/'+GIT+'/b01/fixtures',outside_cleanroom=True,durable=True,readback_group_sha256=ih[i])))
    elif k=='RECOVERY':
     if i not in self.rec:continue
     p=self.rec[i];assert json.loads(p.read_bytes())['actual_exact_match']
     o['checks'].append(row(i,k,p,recovery=dict(fresh_isolated=True,original_unavailable=True,offline_required=False,offline_proven=None,declared_inputs_only=True,criterion='EXACT',outcome='PASS')))
    elif k=='EXCEPTION':
     a=cfg[i]['adjudication'];assert a is not None;o['checks'].append(row(i,k,dpath,evidence=a))
    elif k=='DELIVERY':
     z=self.candidate/i/'payload.zip'
     with zipfile.ZipFile(z) as zz:
      assert zz.testzip() is None and zz.namelist()==['payload.txt'] and zz.read('payload.txt')==file_bytes('payload.txt')
     p=wr(dir/'delivery-map.json',dict(wrapper=pin(z),member='payload.txt',delivered=remote['payload.txt']['pin'],byte_equal=True))
     o['checks'].append(row(i,k,p,delivery=dict(payload_map=pin(p),all_required_payloads_matched=True,destinations=['recipient'],exact_wrapper_required=False,wrapper_identity_match=None)))
    elif k in ('QUALIFICATION','ADVERSE_PRESERVATION'):
     assert self.actual.get(i) is not None
     if i=='out' and (self.candidate/'src'/'source.txt').exists():assert (self.candidate/'out'/'product.txt').read_bytes()==(self.candidate/'src'/'source.txt').read_bytes().upper()
     p=wr(dir/f'{i}-{k.lower()}.json',dict(witness=self.actual[i],observed_members=gm[i],operation_proof=[str(x) for x in self.root.glob('operation-*.json')],scope='synthetic product/qualification, reviewed functional expectation only'))
     o['checks'].append(row(i,k,p))
  if execution in ('COMPLETED','ABANDONED') and ('$build','CONTINUITY') not in omit:
   p=wr(dir/'continuity.json',dict(scope=d['scope'],actual_inventory=pin(iv),retained_readback=pin(ROOT/'retained-readback.json'),stage_receipts=[x['receipt'] for x in o['checkpoints']],no_disposal=True))
   o['checks'].append(row('$build','CONTINUITY',p))
  if old: # intentional drift: only new observation/manifest/dependencies; exact prior check/receipt records remain unchanged.
   o['checkpoints']=copy.deepcopy(old['checkpoints']);o['checks']=copy.deepcopy(old['checks'])
  capture=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).strftime('%Y-%m-%dT%H:%M:%SZ')
  o['as_of']=capture;o['inventory']['observed_at']=capture;o['dependencies']['observed_at']=capture
  if not old:
   for a in o['checks']:a['observed_at']=capture
  wr(dir/'observations.json',o)
  return dir,o
RESULTS=[]; ACTUAL={}
def invoke(id,c,dir,o):
 exp=EXPECT[id]; b= snapshot(c.root);core_before=sha(CORE)
 args=[sys.executable,'-B',str(CORE),'--declaration',str(dir/'declaration.json'),'--observations',str(dir/'observations.json')]
 a=run(args,cwd=c.candidate);b2=run(args,cwd=c.candidate);aft=snapshot(c.root)
 try:r=json.loads(a.stdout)
 except Exception:r={}
 codes={x['code'] for x in r.get('reasons',[])};groups={x['id']:x for x in r.get('groups',[])};errors=[]
 if a.returncode!=0:errors.append('exit')
 if r.get('disposition')!=exp['disposition']:errors.append('disposition')
 if exp.get('reason') and exp['reason'] not in codes:errors.append('reason')
 for e,k in [('resume','resume'),('earliest','earliest_incomplete_stage'),('changed','changed_groups'),('invalidated','invalidated_groups')]:
  if e in exp and exp[e]!=r.get(k):errors.append(e)
 for i,t in exp.get('treat',{}).items():
  if groups.get(i,{}).get('treatment')!=t:errors.append('treatment:'+i)
 for i,checks in exp.get('valid',{}).items():
  if groups.get(i,{}).get('valid_checks')!=checks:errors.append('checks:'+i)
 for i in exp.get('unchanged',[]):
  p={x['id']:x for x in o['prior']['groups']}.get(i,{})
  if groups.get(i,{}).get('basis_sha256')!=p.get('basis_sha256') or groups.get(i,{}).get('local_basis_sha256')!=p.get('local_basis_sha256'):errors.append('unaffected:'+i)
 repeat=a.stdout==b2.stdout and a.returncode==b2.returncode;readonly=b==aft and core_before==sha(CORE)==CANDIDATE
 if not repeat:errors.append('repeat')
 if not readonly:errors.append('read_only')
 if r.get('destructive_action') is not False:errors.append('destructive_action')
 p=dir/'result.json';p.write_bytes(a.stdout);(dir/'stderr.txt').write_bytes(a.stderr)
 row=dict(id=id,scenario=exp['scenario'],expected=exp,actual=r,exit=a.returncode,reason_codes=sorted(codes),repeat_byte_equal=repeat,read_only_snapshot_equal=readonly,before_inventory_sha256=H(b),after_inventory_sha256=H(aft),result=pin(p),status='PASS' if not errors else 'FAIL',errors=errors)
 wr(dir/'case-receipt.json',row);RESULTS.append(row);ACTUAL[id]=(r,p,o);return r,p,o
def prior_for(r,p,d):
 return dict(version='1.1.0',declaration_revision=d['revision'],scope_sha256=r['scope_sha256'],declaration_sha256=r['declaration_sha256'],groups=[dict(id=g['id'],local_basis_sha256=g['local_basis_sha256'],basis_sha256=g['basis_sha256']) for g in r['groups']],verified=True,result=pin(p))
def go(id,c,**kw):
 dir,o=c.observe(id,**kw);return invoke(id,c,dir,o)
def create_build(name,version=1,recover=False):
 c=Case(name)
 if recover:c.recover('src',f'source-v{version}.txt','source.txt')
 c.put('src',f'source-v{version}.txt','source.txt');c.put('out',f'product-v{version}.txt','product.txt',transform=True);c.put('qa','qualification.txt','qualification.txt')
 adj=wr(c.root/'product-adjudication.json',dict(scope=name,authorized_fixture_versions=[remote['source-v1.txt']['pin'],remote['source-v2.txt']['pin'],remote['product-v1.txt']['pin'],remote['product-v2.txt']['pin']],product_declaration='RETAIN controlled generated product',authority=pin(BASE/'scenarios.json')))
 c.set_decl([group('src','SOURCE',1,['source.txt'],recovery='EXACT' if recover else 'NONE'),group('out','ACCEPTED_PRODUCT',2,['product.txt'],manifest=True,depends=['src'],override=dict(treatment='RETAIN',checks=[],adjudication=pin(adj))),group('qa','QUALIFICATION',3,['qualification.txt'])])
 return c
def main():
 # no test runs or case expectations derived from product output; prior pins are actual observations only.
 c=create_build('completed',recover=True);go('01-completed',c)
 a=create_build('iteration-a');ra,pa,oa=go('02-iteration-a',a)
 b=create_build('iteration-b',version=2);go('02-iteration-b',b);go('02-cross-scope-prior',b,prior=prior_for(ra,pa,a.d))
 c=create_build('incremental');r,p,old=go('03-before',c);prior=prior_for(r,p,c.d)
 # Keep original physical bytes before mutating only the two disposable synthetic working files.
 original=c.root/'original-before-change';original.mkdir()
 for g in ('src','out','qa'):
  (original/g).mkdir()
  for f in (c.candidate/g).iterdir():(original/g/f.name).write_bytes(f.read_bytes())
 c.put('src','source-v2.txt','source.txt');c.put('out','product-v2.txt','product.txt',transform=True)
 go('03-drift',c,prior=prior,old=old);go('03-reverified',c,prior=prior)
 # Actual process produces side effect then interrupts; never invoke it again.
 c=Case('interrupted');c.put('src','source-v1.txt','source.txt');effect=c.candidate/'adverse'/'effect.txt';effect.parent.mkdir()
 p=run([sys.executable,'-B','-c','import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(b"effect written before interruption\\n");raise SystemExit(17)',str(effect)])
 assert p.returncode==17 and effect.read_bytes()==file_bytes('effect.txt')
 c.custody['adverse']={'effect.txt':'effect.txt'};c.actual['adverse']=dict(exit=p.returncode,sha256=sha(effect),observed=True,no_replay=True)
 wr(c.root/'operation-interrupted.json',dict(exit=p.returncode,stdout=p.stdout.decode(),stderr=p.stderr.decode(),effect=pin(effect),attempts=1))
 c.set_decl([group('src','SOURCE',1,['source.txt']),group('adverse','ADVERSE',2,['effect.txt'])]);go('04-uncertain',c,execution='INTERRUPTED',stages=3,uncertain=2)
 c=create_build('resume');_,_,o=go('05-before-resume',c,execution='INTERRUPTED',stages=4,omit=[('$build','CONTINUITY')]);prefix=copy.deepcopy(o['checkpoints'])
 _,_,o2=go('05-after-resume',c,retain_prefix=prefix,reuse_manifests=o['manifests']);assert o2['checkpoints'][:4]==prefix
 c=Case('abandoned');c.recover('src','source-v1.txt','source.txt');c.put('src','source-v1.txt','source.txt')
 proc=run([sys.executable,'-B','-c','import sys;sys.stdout.buffer.write(b"REFUSED: intentional synthetic precondition\\n");raise SystemExit(2)'])
 wr(c.root/'operation-refusal-raw.json',dict(exit=proc.returncode,stdout_hex=proc.stdout.hex(),stderr_hex=proc.stderr.hex(),expected_sha256=remote['adverse.txt']['pin']['sha256'],product_absent=not (c.candidate/'product').exists()))
 assert proc.returncode==2 and proc.stdout==file_bytes('adverse.txt') and not (c.candidate/'product').exists()
 c.put('adverse','adverse.txt','adverse.txt');wr(c.root/'operation-refused.json',dict(exit=2,stdout=proc.stdout.decode(),product_absent=True))
 c.set_decl([group('src','SOURCE',1,['source.txt'],recovery='EXACT'),group('product','INTERMEDIATE',2,[]),group('adverse','ADVERSE',3,['adverse.txt'])]);go('06-abandoned',c,execution='ABANDONED',skip=[2,4,5]);go('06-unapproved-skip',c,execution='ABANDONED',skip=[2,4,5],invalid_skip=True)
 c=Case('superseded');c.put('old','product-v1.txt','product.txt')
 adj=wr(c.root/'supersession-adjudication.json',dict(old=remote['product-v1.txt']['pin'],successor=remote['product-v2.txt']['pin'],necessity='candidate old duplicate disposable; canonical predecessor and successor remain retained',scope='synthetic, no actual authority'))
 c.set_decl([group('old','ACCEPTED_PRODUCT',2,['product.txt'],override=dict(treatment='DISPOSABLE',checks=['CUSTODY'],adjudication=pin(adj)))]);go('07-superseded',c);go('07-adjudication-missing',c,omit=[('old','EXCEPTION')])
 c=Case('dependency');c.put('out','product-v1.txt','product.txt');adj=wr(c.root/'retain.json',dict(source=remote['dependency.txt']['pin'],product=remote['product-v1.txt']['pin'],retain=True))
 c.set_decl([group('out','ACCEPTED_PRODUCT',2,['product.txt'],depends=['dep'],override=dict(treatment='RETAIN',checks=[],adjudication=pin(adj)))])
 go('08-retained-dependency',c,external=[ex('dependency.txt','dep')]);go('08-unknown-survival',c,external=[ex('dependency.txt','dep',durable=None)])
 c=Case('transport');z=c.candidate/'transport'/'payload.zip';z.parent.mkdir(parents=True)
 with zipfile.ZipFile(z,'w',zipfile.ZIP_STORED) as zz:zz.writestr(zipfile.ZipInfo('payload.txt',(2026,1,1,0,0,0)),file_bytes('payload.txt'))
 c.set_decl([group('transport','TRANSPORT',2,['payload.zip'])]);go('09-before-delivery',c,external=[ex('payload.txt','recipient',durable=None,state='UNKNOWN')],omit=[('transport','DELIVERY')]);go('09-verified-delivery',c,external=[ex('payload.txt','recipient')])
 c=Case('qualification');c.put('qa','qualification.txt','qualification.txt');c.set_decl([group('qa','QUALIFICATION',3,['qualification.txt'])]);go('10-missing-qualification',c,omit=[('qa','QUALIFICATION')]);go('10-qualification-retained',c)
 c=Case('override');c.put('log','log.txt','log.txt');c.set_decl([group('log','ROUTINE_LOG',2,['log.txt'])],defaults=[dict(level='TEMPLATE',role='ROUTINE_LOG',checks=[],treatment='DISPOSABLE'),dict(level='PROJECT',role='ROUTINE_LOG',checks=['CUSTODY'],treatment='RETAIN')]);go('11-retention-override',c)
 c.d=copy.deepcopy(c.d);c.d['defaults'][0]['treatment']='RETAIN';c.d['defaults'][1]['treatment']='DISPOSABLE';go('11-weakened-default',c)
 a=Case('simultaneous-a','SYN-A',['SYN-A','SYN-B']);b=Case('simultaneous-b','SYN-B',['SYN-A','SYN-B'])
 a.put('src','dependency.txt','dependency.txt');b.put('out','product-v1.txt','product.txt');adj=wr(b.root/'retain.json',dict(source=remote['dependency.txt']['pin'],product=remote['product-v1.txt']['pin'],retain=True))
 a.set_decl([group('src','SOURCE',1,['dependency.txt'])],protected=['src'])
 b.set_decl([group('out','ACCEPTED_PRODUCT',2,['product.txt'],depends=['dep-A'],override=dict(treatment='RETAIN',checks=[],adjudication=pin(adj)))])
 sa=snapshot(a.candidate);sb=snapshot(b.candidate)
 go('12-project-a-hold',a,external=[ex('product-v1.txt','consumer-B','SYN-B')],extra_edges=[dict(consumer='consumer-B',target='src',target_identity=H([dict(path='dependency.txt',kind='FILE',bytes=len(file_bytes('dependency.txt')),sha256=hashb(file_bytes('dependency.txt')))]))])
 go('12-project-b',b,external=[ex('dependency.txt','dep-A','SYN-A')]);assert sa==snapshot(a.candidate) and sb==snapshot(b.candidate)
 wr(ROOT/'simultaneous-witness.json',dict(project_a=sa,project_b=sb,both_present_and_unchanged=True))
 # No necessary artifacts removed; all candidate and retained files are preserved as evidence plus exact manifests.
 audit=[dict(path=x.relative_to(ROOT).as_posix(),bytes=x.stat().st_size,sha256=sha(x)) for x in sorted(ROOT.rglob('*')) if x.is_file()]
 wr(ROOT/'evidence-manifest.json',audit)
 summary=[]
 for s in plan['scenarios']:
  rs=[r for r in RESULTS if r['scenario']==s['id']];summary.append(dict(scenario=s['id'],expected_case_count=len(s['cases']),actual_case_count=len(rs),status='PASS' if len(rs)==len(s['cases']) and all(r['status']=='PASS' for r in rs) else 'FAIL',cases=[dict(id=r['id'],status=r['status'],errors=r['errors'],disposition=r['actual'].get('disposition'),reason_codes=r['reason_codes'],repeat=r['repeat_byte_equal'],read_only=r['read_only_snapshot_equal']) for r in rs]))
 wr(ROOT/'summary.json',dict(scenarios=summary,total=len(RESULTS),expected_total=len(EXPECT),all_cases_expected=set(r['id'] for r in RESULTS)==set(EXPECT),pass_count=sum(r['status']=='PASS' for r in RESULTS),candidate_unchanged=sha(CORE)==CANDIDATE,scenario_plan=PLAN,fixture_pins=FP))
 print(json.dumps(dict(scenarios=[(s['scenario'],s['status']) for s in summary],cases=len(RESULTS),passes=sum(r['status']=='PASS' for r in RESULTS),failures=[(r['id'],r['errors'],r['reason_codes']) for r in RESULTS if r['status']!='PASS']),sort_keys=True))
 return 0 if len(RESULTS)==len(EXPECT) and all(r['status']=='PASS' for r in RESULTS) else 1
if __name__=='__main__':
 try:raise SystemExit(main())
 except Exception as e:
  import traceback
  wr(ROOT/'harness-failure.json',dict(error=type(e).__name__,detail=str(e),traceback=traceback.format_exc(),completed_cases=[r['id'] for r in RESULTS]));raise
