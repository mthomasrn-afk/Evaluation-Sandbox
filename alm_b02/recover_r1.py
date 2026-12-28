#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Later authorized native recovery procedure only.
No candidate import; do not execute in D3-R1 construction. Captures real worker process.
"""
import argparse,datetime,json,os,platform,subprocess,sys
from pathlib import Path
from prepare_r1 import sha,cj,read,write,obj,identity,files,walk
def clock():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def validate_native(plan):
 assert sys.version_info[:3]==(3,12,10),'native CPython 3.12.10 required'
 assert platform.machine().lower() in ('x86_64','amd64')
 assert (os.name=='nt')==(plan['platform']=='windows-x64'),'native platform mismatch'
 assert plan['platform'] in ('linux-x64','windows-x64')
 assert os.environ.get('GITHUB_RUN_ID'),'actual authorized native runner identity required'
def worker(plan_path,scope):
 plan=read(plan_path);validate_native(plan)
 inp=scope/'inputs';expected=plan['declared_inputs'];actual=files(inp)
 assert actual==expected and files(scope)=={'inputs/'+n:v for n,v in expected.items()} and {x['path'] for x in walk(scope) if x['kind']=='DIR'}=={'inputs'},'unexpected input/scope entry'
 required=set(plan['required_names']);missing=sorted(required-set(actual))
 assert set(actual)<=required
 output=scope/'output';output.mkdir(exist_ok=False);recovered=None
 if not missing:
  if plan['recipe']=='B02-PRODUCT-UPPER-JOIN-v1':
   assert required=={'part-a.txt','part-b.txt'} and plan['output_filename']=='product.txt'
   b=(inp/'part-a.txt').read_bytes().upper()+b':'+(inp/'part-b.txt').read_bytes().upper()+b'\n'
  elif plan['recipe']=='B02-SOURCE-CONCAT-v1':
   assert required=={'prefix.txt','suffix.txt'} and plan['output_filename']=='src.txt'
   b=(inp/'prefix.txt').read_bytes()+(inp/'suffix.txt').read_bytes()
  else:raise ValueError('unrecognized pinned recipe')
  q=write(output/plan['output_filename'],b);recovered={'filename':q.name,**identity(q)}
 witness=dict(case_id=plan['case_id'],view=plan['view'],plan_sha256=sha(plan_path.read_bytes()),recipe=plan['recipe'],inputs=actual,missing=missing,exit_code=2 if missing else 0,recovered=recovered,actual_operation_only=True)
 obj(scope/'witness.json',witness);return witness['exit_code']
def capture(plan_path,scope,evidence):
 plan=read(plan_path);validate_native(plan)
 assert not evidence.exists() and not evidence.is_relative_to(scope) and not scope.is_relative_to(evidence)
 assert not plan_path.is_relative_to(scope),'plan/control metadata separate from payload-only scope'
 before=files(scope);bd=sorted(x['path'] for x in walk(scope) if x['kind']=='DIR');assert before=={'inputs/'+k:v for k,v in plan['declared_inputs'].items()} and bd==['inputs']
 start=clock();r=subprocess.run([sys.executable,'-B',str(Path(__file__).resolve()),'worker','--plan',str(plan_path),'--scope',str(scope)],cwd=scope,capture_output=True,timeout=120);end=clock()
 evidence.mkdir(parents=True,exist_ok=False)
 write(evidence/'stdout.bin',r.stdout);write(evidence/'stderr.bin',r.stderr)
 witness=scope/'witness.json'
 w=read(witness) if witness.is_file() else None
 if w:
  assert r.returncode==w['exit_code'] and w['plan_sha256']==sha(plan_path.read_bytes())
  write(evidence/'witness.json',witness.read_bytes())
  if w['recovered']:
   q=scope/'output'/w['recovered']['filename'];assert identity(q)=={k:w['recovered'][k] for k in ('bytes','sha256')}
   write(evidence/'recovered.bin',q.read_bytes())
 obj(evidence/'process-receipt.json',dict(case_id=plan['case_id'],view=plan['view'],platform=plan['platform'],python=platform.python_version(),architecture=platform.machine(),actual_os=platform.platform(),native_run_id=os.environ['GITHUB_RUN_ID'],runner_image=os.environ.get('ImageVersion'),started_utc=start,ended_utc=end,recipe=plan['recipe'],plan_sha256=sha(plan_path.read_bytes()),exit_code=r.returncode,before=before,before_dirs=bd,after=files(scope),after_dirs=sorted(x['path'] for x in walk(scope) if x['kind']=='DIR'),witness=identity(evidence/'witness.json') if w else None,recovered=identity(evidence/'recovered.bin') if (evidence/'recovered.bin').is_file() else None,stdout=identity(evidence/'stdout.bin'),stderr=identity(evidence/'stderr.bin'),isolation_verified_by_capture=False,scope='actual raw worker process; independent reviewer must prove original unavailable and declared-input-only isolation'))
 return r.returncode
def main():
 p=argparse.ArgumentParser();p.add_argument('action',choices=['worker','capture']);p.add_argument('--plan',type=Path,required=True);p.add_argument('--scope',type=Path,required=True);p.add_argument('--evidence',type=Path)
 a=p.parse_args();plan=a.plan.resolve();scope=a.scope.resolve()
 return worker(plan,scope) if a.action=='worker' else capture(plan,scope,a.evidence.resolve())
if __name__=='__main__':
 if not __debug__:raise SystemExit('optimized mode forbidden')
 raise SystemExit(main())
