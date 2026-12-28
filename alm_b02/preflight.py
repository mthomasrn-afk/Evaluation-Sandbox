"""Native prerequisite capture only; candidate challenges and reviewer binding prohibited."""
import base64,gzip,datetime,hashlib,json,os,platform,shutil,subprocess,sys,zipfile
from pathlib import Path
from prepare_r1 import files,walk,identity
P=Path(__file__).resolve().parent; ROOT=P.parent; OUT=Path(os.environ['RUNNER_TEMP'])/'b02-prep'
SPEC='windows-x64' if os.name=='nt' else 'linux-x64'
CANDIDATE='509085e5fd05a40e83ee136fbcfd011485839cd7'
TREE='cccd2a3af057cfe5d7e63f90d03ec53a99b53482'
SHA='dbcd5e488478a2f8295b84c1312e57f3e5163d66aa134a205183ff6955318329'
PRIOR=['B02-13','B02-S01','B02-S04','B02-S05','B02-S12','B02-S18']
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def read(p):return json.loads(p.read_bytes())
def write(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((json.dumps(x,sort_keys=True,separators=(',',':'))+'\n').encode())
def process(args,cwd,output):
 output.mkdir(parents=True,exist_ok=False)
 start=now();r=subprocess.run(args,cwd=cwd,capture_output=True,timeout=120);end=now()
 (output/'stdout.bin').write_bytes(r.stdout);(output/'stderr.bin').write_bytes(r.stderr)
 row=dict(command=[str(a) for a in args],cwd=str(cwd),started_utc=start,ended_utc=end,exit_code=r.returncode,stdout=identity(output/'stdout.bin'),stderr=identity(output/'stderr.bin'))
 write(output/'process.json',row)
 return r,row
def ziproot(path,root):
 with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED) as z:
  for n in sorted(files(root)):z.write(root/n,n)
def main():
 assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('amd64','x86_64')
 OUT.mkdir(); E=OUT/'evidence';E.mkdir();stage=OUT/'transfer';stage.mkdir()
 p=ROOT/'alm/reconcile.py';assert identity(p)['sha256']==SHA
 assert subprocess.check_output(['git','rev-parse',CANDIDATE+'^{tree}'],cwd=ROOT).decode().strip()==TREE
 assert subprocess.check_output(['git','show',CANDIDATE+':alm/reconcile.py'],cwd=ROOT)==p.read_bytes()
 assert identity(ROOT/'alm/Contract.json')['sha256']=='03f9914f12cad748c7c30ea9d488b1716821df25e7af3b1bfedc2692c1224600'
 pins=read(P/'authorized-input-pins.json')
 for n,v in pins.items():
  q=P/n
  if n.startswith('receipts/'):
   b=gzip.decompress(base64.b64decode((P/(n+'.gz.b64')).read_bytes()));q.write_bytes(b)
  assert identity(q)==v,n
 runtime=dict(platform=SPEC,python=platform.python_version(),architecture=platform.machine(),actual_os=platform.platform(),runner_os=os.environ['RUNNER_OS'],image_os=os.environ.get('ImageOS'),runner_image=os.environ.get('ImageVersion'),native_run_id=os.environ['GITHUB_RUN_ID'],job=os.environ['GITHUB_JOB'],candidate_commit=CANDIDATE,candidate_tree=TREE,candidate_sha256=SHA,execution_commit=os.environ['GITHUB_SHA'],actual_utc=now())
 write(E/'runtime.json',runtime)
 f=OUT/'fixtures'
 for n,args in [('generate',[sys.executable,'-B',str(P/'generate.py'),'--platform',SPEC,'--output',str(f)]),('verify',[sys.executable,'-B',str(P/'verify.py'),'--root',str(f)]),('prepare',[sys.executable,'-B',str(P/'prepare_r1.py'),'--root',str(f),'--platform',SPEC])]:
  r,_=process(args,OUT,E/n);assert r.returncode==0,(n,r.stderr.decode(errors='replace'))
 cross=read(P/'receipts'/f'{SPEC}-identity-crosswalk.json');actual=files(f)
 want={n:v.get('new',v.get('same')) for n,v in cross['files'].items()}
 want.update({'R1/'+n:v.get('new',v.get('same')) for n,v in cross['supplements'].items() if 'new' in v or 'same' in v})
 assert set(actual)-set(want)=={'MANIFEST.json','R1/R1_ADDENDUM_MANIFEST.json'} and set(want)<=set(actual),(set(want)-set(actual),set(actual)-set(want))
 mismatch={n:{'expected':v,'actual':actual.get(n)} for n,v in want.items() if actual.get(n)!=v}
 write(E/'crosswalk-verification.json',dict(total=len(want),mismatches=mismatch,fixture_files=len(actual),host=SPEC,authority=identity(P/'receipts'/f'{SPEC}-identity-crosswalk.json')))
 assert not mismatch
 # immutable reference snapshot archived outside invocation scope, before invoking candidate.
 ziproot(E/'fixture-snapshot.zip',f);write(E/'fixture-identities.json',actual)
 write(E/'roster.json',[dict(case_id=x['case_id'],platform=SPEC,challenge='NOT_INVOKED_REVIEW_GATE') for x in read(f/'CORRESPONDENCE.json')])
 for case in PRIOR:
  c=E/'prior'/case;c.mkdir(parents=True)
  view=f/case/'baseline';work=OUT/'calls'/case;work.mkdir(parents=True)
  for n in ['declaration.json','observations.json']:shutil.copyfile(view/n,work/n)
  before=files(work);start=now()
  r,rec=process([sys.executable,'-B',str(p),'--declaration',str(work/'declaration.json'),'--observations',str(work/'observations.json')],work,c/'invocation')
  (c/'actual-result.json').write_bytes(r.stdout)
  after=files(work);current=files(f)
  write(c/'actual-execution-receipt.json',dict(**runtime,case_id=case,view='baseline',started_utc=start,ended_utc=now(),fixture_declaration=identity(view/'declaration.json'),fixture_observations=identity(view/'observations.json'),baseline_registry=identity(view/'basis-registry.json'),result=identity(c/'actual-result.json'),invocation=rec,scope_before=before,scope_after=after,fixture_snapshot_unchanged=current==actual,read_only_observed=before==after and current==actual,independent_attestation=None))
  assert before==after and current==actual
  # Process exit recorded; no disposition interpretation or rerun.
 # Current historical obligation evidence and raw survivor reads for reviewer; no attestation.
 for case in ['B02-S05','B02-S12','B02-S18']:
  b=f/case/'baseline';v=f/case/'challenge';o0=read(b/'observations.json');o=read(v/'observations.json')
  original=b/'candidate/qa/qa.txt';old=next(x for x in o0['dependencies']['external'] if x['id']=='qa-survivor');current=next((x for x in o['dependencies']['external'] if x['id']=='qa-survivor'),None)
  e=E/'survivors'/case;e.mkdir(parents=True)
  for label,q in [('original.bin',original),('authorization-time.bin',f/old['location'])]+([('current.bin',f/current['location'])] if current else []):shutil.copyfile(q,e/label)
  write(e/'actual-readback.json',dict(case_id=case,actual_utc=now(),original=identity(e/'original.bin'),authorization_time=identity(e/'authorization-time.bin'),current=identity(e/'current.bin') if current else None,current_observation=current,authority=identity(f/case/'authority.json'),identity_equal=(e/'current.bin').read_bytes()==(e/'original.bin').read_bytes() if current else None,independent_attestation=None))
 # Transfer only exact plan + declared pieces (recovery) or staged live files; no original/reference bytes.
 for case,view in [('B02-06','baseline'),('B02-06','challenge'),('B02-15','baseline'),('B02-15','challenge'),('B02-S17','baseline'),('B02-05','live'),('B02-08','live')]:
  unit=case+'-'+view;dest=stage/unit;dest.mkdir();d=f/'R1'/case
  for n in ['witness.py','prepare_r1.py','recover_r1.py' if view!='live' else 'live_scope.py']:shutil.copyfile(P/n,dest/n)
  if view!='live':
   shutil.copyfile(d/view/'plan.json',dest/'plan.json');shutil.copytree(d/view/'inputs',dest/'payload'/'inputs')
  else:
   shutil.copyfile(d/'live-plan.json',dest/'plan.json')
   r,_=process([sys.executable,'-B',str(P/'live_scope.py'),'stage','--plan',str(d/'live-plan.json'),'--archive',str(d/'live-transfer.zip'),'--root',str(dest/'payload')],OUT,E/'stage'/unit)
   assert r.returncode==0,r.stderr
  write(dest/'transport-manifest.json',files(dest))
 write(E/'transport-register.json',{x.name:files(x) for x in sorted(stage.iterdir())})
 write(E/'evidence-manifest.json',files(E))
 print('66-case roster preparation half:',SPEC,'33 fixtures; six predecessor invocations; no challenge.')
if __name__=='__main__':main()
