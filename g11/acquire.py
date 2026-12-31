import base64, gzip, json, os, sys, subprocess, hashlib, pathlib, platform, datetime, copy
P=pathlib.Path
here=P(__file__).resolve().parent
repo=here.parent
os.chdir(repo)
def git(*args):
 return subprocess.check_output(['git',*args],cwd=repo).decode().strip()
def sha(b): return hashlib.sha256(b).hexdigest()
def pin(p): 
 b=p.read_bytes(); return dict(bytes=len(b),sha256=sha(b))
def write(p,x): 
 p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n',encoding='utf-8',newline='\n')
def now(): return datetime.datetime.now(datetime.timezone.utc).isoformat()
def snapshot(root):
 return [{'path':p.relative_to(root).as_posix(),'kind':'DIR' if p.is_dir() else 'FILE','bytes':None if p.is_dir() else p.stat().st_size,'sha256':None if p.is_dir() else pin(p)['sha256']} for p in sorted(root.rglob('*'),key=lambda p:p.relative_to(root).as_posix())]
host=os.environ['HOST_LABEL']
assert (host,os.name) in [('ubuntu-24.04','posix'),('windows-2022','nt')]
assert platform.python_version()=='3.12.10' and platform.machine().lower() in ('amd64','x86_64')
base='509085e5fd05a40e83ee136fbcfd011485839cd7'
target='1488e14f4a838996a349dc467107f124a281253b'
tree='530ebb2dbf1ca0b270f9750162b9dbc735db348a'
# Staging files survive the checkout as a separate directory.
scratch=P(os.environ['RUNNER_TEMP'])/'g11-actual';scratch.mkdir()
stage=scratch/'stage';stage.mkdir()
for p in here.iterdir():
 if p.is_file(): (stage/p.name).write_bytes(subprocess.check_output(['git','show','HEAD:g11/'+p.name],cwd=repo))
git('config','core.autocrlf','false')
candidate=scratch/'candidate';git('worktree','add','--detach',str(candidate),base);repo=candidate;os.chdir(repo)
assert git('rev-parse','HEAD^{tree}')=='cccd2a3af057cfe5d7e63f90d03ec53a99b53482'
git('apply','--index',str(stage/'CORRECTIVE_SOURCE.diff'))
assert git('write-tree')==tree
assert git('hash-object','-t','commit','-w',str(stage/'PROPOSED_COMMIT_OBJECT.txt'))==target
git('checkout','--detach',target)
assert git('rev-parse','HEAD^{tree}')==tree
rows=json.loads((stage/'source-tree-verification.json').read_text())
actual={}
for line in git('ls-tree','-r',target).splitlines():
 meta,path=line.split('\t');mode,typ,blob=meta.split();actual[path]=(mode,blob)
assert len(actual)==len(rows)==46
for r in rows:
 p=repo/r['path'];assert actual[r['path']]==(r['mode'],r['blob']) and pin(p)=={k:r[k] for k in ('bytes','sha256')},r['path']
source=repo/'alm/reconcile.py';contract=repo/'alm/Contract.json'
assert pin(source)['sha256']=='0c5c3426cdaf3761a16674b7d36cae93981d952ac593bd842d10f5a1fe769a40'
assert pin(contract)['sha256']=='03f9914f12cad748c7c30ea9d488b1716821df25e7af3b1bfedc2692c1224600'
out=scratch/'evidence';out.mkdir()
write(out/'candidate.json',dict(commit=target,tree=tree,source=pin(source),contract=pin(contract),files=rows,staging_sha=os.environ['GITHUB_SHA'],host=host,python=sys.version,platform=platform.platform(),architecture=platform.machine(),runner_image=os.getenv('ImageVersion'),runner_image_os=os.getenv('ImageOS'),run=os.getenv('GITHUB_RUN_ID'),job=os.getenv('GITHUB_JOB')))
files=json.loads(gzip.decompress(base64.b64decode((stage/'baselines.json.gz.b64').read_bytes())))[host]
physical=out/'restored'
for name,v in files.items():
 p=physical/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(base64.b64decode(v['data']));assert pin(p)=={k:v[k] for k in ('bytes','sha256')}
def verify_pins(x,root):
 if isinstance(x,dict):
  if {'locator','bytes','sha256'}<=x.keys() and isinstance(x['locator'],str):
   p=root/x['locator']; assert p.is_file() and pin(p)=={k:x[k] for k in ('bytes','sha256')},str(p)
  for v in x.values(): verify_pins(v,root)
 elif isinstance(x,list):
  for v in x:verify_pins(v,root)
def invoke(label,decl,obs,root):
 d=out/'acquisitions'/label;d.mkdir(parents=True)
 before=snapshot(root)
 cmd=[sys.executable,'-I','-B',str(source),'--declaration',str(decl),'--observations',str(obs)]
 started=now();p=subprocess.run(cmd,cwd=root,capture_output=True,timeout=60);ended=now()
 after=snapshot(root)
 (d/'stdout.bin').write_bytes(p.stdout);(d/'stderr.bin').write_bytes(p.stderr)
 (d/'declaration.json').write_bytes(decl.read_bytes());(d/'observations.json').write_bytes(obs.read_bytes())
 write(d/'before.json',before);write(d/'after.json',after)
 receipt=dict(case_id=label,view='unchanged-predecessor-only',command=cmd,cwd=str(root),started_utc=started,ended_utc=ended,exit_code=p.returncode,stdout=pin(d/'stdout.bin'),stderr=pin(d/'stderr.bin'),fixture_declaration=pin(decl),fixture_observations=pin(obs),read_only_observed=before==after,candidate_commit=target,candidate_tree=tree,candidate_sha256=pin(source)['sha256'],contract_sha256=pin(contract)['sha256'],host=host,native_run_id=os.getenv('GITHUB_RUN_ID'),independent_attestation=None)
 write(d/'actual-execution-receipt.json',receipt)
 assert before==after and p.returncode==0,(label,p.returncode,p.stderr)
 r=json.loads(p.stdout);(d/'actual-result.json').write_bytes(p.stdout)
 prior=dict(version='1.2.0',declaration_revision=json.loads(decl.read_bytes())['revision'],declaration_sha256=r['declaration_sha256'],scope_sha256=r['scope_sha256'],result=pin(d/'actual-result.json'),groups=[{k:g[k] for k in ('id','basis_sha256','local_basis_sha256','inventory_sha256')} for g in r['groups']],verified=False,carried_history=r['historical_registry'],new_removed_history=None)
 write(d/'prior-plan-unattested.json',prior)
 return r,receipt
for c in ('B02-S01','B02-13'):
 p=physical/c/'baseline';decl=p/'declaration.json';obs=p/'observations.json';o=json.loads(obs.read_bytes());assert o['prior'] is None and o['successor'] is None
 assert snapshot(p/'candidate')==o['inventory']['entries']
 verify_pins(json.loads(decl.read_bytes()),physical);verify_pins(o,physical)
 invoke(c,decl,obs,physical)
# Import accepted disclosed baseline constructor only; never call its run/main/successor.
os.environ['RUNNER_TEMP']=str(out/'bridge')
sys.path.insert(0,str(repo/'alm'))
import qualify_r2 as q
for label,name,dependent in [('R1-01','R1-01-baseline',False),('R1-02','R1-02-baseline',True),('R2-09','base',False)]:
 d,o,b,live,keep,mem=q.initial(name,dependent=dependent)
 assert o['prior'] is None and o['successor'] is None
 decl=q.write(q.ROOT/'baseline-inputs'/name/'declaration.json',d);obs=q.write(q.ROOT/'baseline-inputs'/name/'observations.json',o)
 assert q.snapshot(live)==o['inventory']['entries']
 verify_pins(d,q.ROOT);verify_pins(o,q.ROOT)
 r,receipt=invoke(label,decl,obs,q.ROOT)
 if label=='R2-09':
  # Raw existing historical obligation, actual current survivor readback. No authorization issued.
  historic=keep/'evidence/accept.json';current=q.bytesfile(q.ROOT/'pending-R2-09-current'/'accept.json',historic.read_bytes())
  origin=next(g for g in r['groups'] if g['id']=='qa');members=q.snapshot(current.parent);assert members==mem['qa'] and origin['inventory_sha256']==q.H(members)
  write(out/'acquisitions'/label/'historical-readback-unattested.json',dict(required_origin=origin,prior_declaration=r['declaration_sha256'],historical_original=q.pin(historic),current=q.pin(current),current_members=members,actual_identity=q.H(members),nomination='qa-canonical',eligible_prefix=o['checkpoints'][:3],authorization=None,independent_attestation=None,observed_at=q.TIME,valid_until=q.END))
write(out/'complete.json',dict(host=host,acquired=['B02-S01','B02-13','R1-01','R1-02','R2-09'],challenged_invocations=0,independent_attestations=0))
