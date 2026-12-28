#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Data-independent recovery and factual evidence capture. No source preparation or output oracle."""
import datetime,hashlib,json,os,platform,stat,subprocess,sys
from pathlib import Path

def clock():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def ident(p):
 b=p.read_bytes();return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def dump(p,o):p.write_bytes((json.dumps(o,sort_keys=True,separators=(',',':'))+'\n').encode())
def scan(root):
 f={};d=[]
 for p in sorted(root.rglob('*')):
  s=p.lstat();assert not p.is_symlink() and not getattr(s,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0)
  n=p.relative_to(root).as_posix()
  if stat.S_ISDIR(s.st_mode):d.append(n)
  else:
   assert stat.S_ISREG(s.st_mode);f[n]=ident(p)
 return f,sorted(d)
def worker(control,scope):
 c=json.loads(control.read_bytes());before,dirs=scan(scope)
 actual={n.removeprefix('inputs/'):v for n,v in before.items()}
 assert dirs==['inputs'] and before=={'inputs/'+n:v for n,v in c['declared_inputs'].items()}
 missing=sorted(set(c['required_names'])-set(actual));assert set(actual)<=set(c['required_names'])
 out=scope/'output';out.mkdir();recovered=None
 if not missing:
  inputs=scope/'inputs'
  if c['recipe']=='B02-PRODUCT-UPPER-JOIN-v1':
   assert set(c['required_names'])=={'part-a.txt','part-b.txt'} and c['output_filename']=='product.txt'
   data=(inputs/'part-a.txt').read_bytes().upper()+b':'+(inputs/'part-b.txt').read_bytes().upper()+b'\n'
  elif c['recipe']=='B02-SOURCE-CONCAT-v1':
   assert set(c['required_names'])=={'prefix.txt','suffix.txt'} and c['output_filename']=='src.txt'
   data=(inputs/'prefix.txt').read_bytes()+(inputs/'suffix.txt').read_bytes()
  else:raise ValueError('unknown recipe')
  p=out/c['output_filename'];p.write_bytes(data);recovered={'filename':p.name,**ident(p)}
 rc=2 if missing else 0
 dump(scope/'witness.json',dict(case_id=c['case_id'],view=c['view'],plan_sha256=c['plan_sha256'],recipe=c['recipe'],inputs=actual,missing=missing,exit_code=rc,recovered=recovered,actual_operation_only=True))
 return rc
def capture(root,evidence):
 assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('amd64','x86_64')
 c=json.loads((root/'control.json').read_bytes());assert (os.name=='nt')==(c['platform']=='windows-x64')
 tr=json.loads((root/'transfer-manifest.json').read_bytes());fs,dirs=scan(root)
 assert fs=={**tr,'transfer-manifest.json':ident(root/'transfer-manifest.json')} and dirs==['payload','payload/inputs']
 assert set(tr)=={'runner.py','control.json'}|{'payload/inputs/'+n for n in c['declared_inputs']}
 scope=root/'payload';before,bd=scan(scope)
 workspace=Path(os.environ['GITHUB_WORKSPACE']);wf,wd=scan(workspace);assert not wf and not wd
 evidence.mkdir(parents=True,exist_ok=False)
 # Explicit environment allowlist for child; no GitHub tokens or artifact endpoints forwarded.
 env={k:os.environ[k] for k in ('SYSTEMROOT','SystemRoot','WINDIR','TEMP','TMP','TMPDIR','LANG','LC_ALL') if k in os.environ}
 cmd=[sys.executable,'-I','-B',str(root/'runner.py'),'worker',str(root/'control.json'),str(scope)]
 start=clock();r=subprocess.run(cmd,cwd=scope,env=env,capture_output=True,timeout=60);end=clock()
 after,ad=scan(scope)
 (evidence/'stdout.bin').write_bytes(r.stdout);(evidence/'stderr.bin').write_bytes(r.stderr)
 (evidence/'witness.json').write_bytes((scope/'witness.json').read_bytes());w=json.loads((evidence/'witness.json').read_bytes())
 assert r.returncode==w['exit_code'] and r.returncode in (0,2)
 recovered=None
 if w['recovered']:
  p=scope/'output'/w['recovered']['filename'];(evidence/'recovered.bin').write_bytes(p.read_bytes());recovered=ident(evidence/'recovered.bin')
 expected=dict(before);expected['witness.json']=ident(evidence/'witness.json')
 if recovered:expected['output/'+w['recovered']['filename']]=recovered
 assert after==expected and ad==['inputs','output']
 dump(evidence/'process-receipt.json',dict(case_id=c['case_id'],view=c['view'],platform=c['platform'],python=platform.python_version(),architecture=platform.machine(),actual_os=platform.platform(),native_run_id=os.environ['GITHUB_RUN_ID'],runner_image=os.environ.get('ImageVersion'),started_utc=start,ended_utc=end,recipe=c['recipe'],plan_sha256=c['plan_sha256'],exit_code=r.returncode,before=before,before_dirs=bd,after=after,after_dirs=ad,witness=ident(evidence/'witness.json'),recovered=recovered,stdout=ident(evidence/'stdout.bin'),stderr=ident(evidence/'stderr.bin'),isolation_verified_by_capture=False,scope='fresh job local transferred files only; independent review required'))
 for n in ('control.json','transfer-manifest.json','runner.py'):(evidence/n).write_bytes((root/n).read_bytes())
 dump(evidence/'isolation-observations.json',dict(actual_utc=start,native_run_id=os.environ['GITHUB_RUN_ID'],job=os.environ['GITHUB_JOB'],run_attempt=os.environ['GITHUB_RUN_ATTEMPT'],source_commit=os.environ['GITHUB_SHA'],transfer_files=fs,transfer_dirs=dirs,workspace_files=wf,workspace_dirs=wd,transfer_root=str(root),payload_root=str(scope),workspace=str(workspace),command=cmd,child_environment_names=sorted(env),actual_local_input_inventory=before,actual_local_input_dirs=bd,after=after,after_dirs=ad,network_isolation_claim=False,os_global_access_enforcement_claim=False,reviewer_verified=False,limitations='No checkout or historical material transferred in this job; no global enumeration or network isolation, public repository remains network-accessible. Only local scoped transfer exclusion proven.'))
 dump(evidence/'evidence-manifest.json',scan(evidence)[0])
 return 0
if __name__=='__main__':
 if sys.argv[1]=='worker':raise SystemExit(worker(Path(sys.argv[2]),Path(sys.argv[3])))
 raise SystemExit(capture(Path(sys.argv[2]).resolve(),Path(sys.argv[3]).resolve()))
