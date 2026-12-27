#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native public DEV development harness (not independent qualification)."""
import argparse,hashlib,json,os,platform,sqlite3,subprocess,sys,shutil,time
from pathlib import Path
from dev_fixture import make_case,fileset,filemap,write,dump,sha
from projection import project,ident,canon
HERE=Path(__file__).resolve().parent
def main():
 a=argparse.ArgumentParser();a.add_argument('--host',required=True,choices=['windows-2022','ubuntu-24.04']);a.add_argument('--out',required=True,type=Path);a.add_argument('--parent',required=True,type=Path);a.add_argument('--preview',action='store_true');a.add_argument('--reuse-parent-regression-run');v=a.parse_args()
 host=v.host;root=v.out.resolve();root.mkdir(parents=True,exist_ok=False);work=root/'fixture-control';work.mkdir();evidence=root/'evidence';evidence.mkdir()
 if not v.preview:
  assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('amd64','x86_64') and (os.name=='nt')==(host=='windows-2022') and os.environ.get('GITHUB_RUN_ID')
 runtime=dict(host_label=host,python=platform.python_version(),arch=platform.machine(),actual_os=platform.platform(),sqlite=sqlite3.sqlite_version,executable=ident(Path(sys.executable).read_bytes()),image_os=os.environ.get('ImageOS'),image_version=os.environ.get('ImageVersion'),run_id=os.environ.get('GITHUB_RUN_ID'),checkout_commit=os.environ.get('GITHUB_SHA'),preview=v.preview)
 pins=json.loads((HERE/'source-pins.json').read_bytes())
 actual_sources={n:ident((HERE/n).read_bytes()) for n in pins};assert actual_sources==pins
 runtime['candidate_sources']=actual_sources;dump(evidence/'runtime.json',runtime)
 f=json.loads((HERE/'parent-pins.json').read_bytes());parent=work/'parent'
 for n,pin in f['members'].items():
  b=(v.parent/n).read_bytes();assert ident(b)==pin;write(parent/n,b)
 assert filemap(parent)==f['members']
 spec=json.loads((HERE/'disclosed-dev.json').read_bytes());assert len(spec)==12 and {x['id'] for x in spec}=={f'DEV-{n:02}' for n in range(1,13)}
 common={x['perturbation']:int(x['id'].split('-')[1]) for x in spec}
 # These are literal disclosed engineering controls, never candidate inputs or private oracle.
 required={'DEV-01':set(),'DEV-02':{'TYPE_INTEGER_REQUIRED','SUBJECT_REFUSED','PROCESS_NONZERO'},'DEV-03':{'DEPENDENCY_IDENTITY_MISMATCH'},'DEV-04':{'DERIVED_IDENTITY_MISMATCH'},'DEV-05':{'DERIVED_IDENTITY_MISMATCH'},'DEV-06':{'DERIVED_IDENTITY_MISMATCH','UPSTREAM_IDENTITY_DIVERGENCE'},'DEV-07':{'REQUIRED_RECEIPT_MISSING_OR_UNVERIFIED'},'DEV-08':{'PROCESS_LAUNCH_ERROR'},'DEV-09':{'CONTRADICTORY_VERIFICATION_REQUIREMENT'},'DEV-10':{'PARENT_IDENTITY_MISMATCH'},'DEV-11':{'DERIVED_IDENTITY_MISMATCH','VERIFICATION_CONTROL_MISMATCH'},'DEV-12':{'WRITE_SCOPE_CONFLICT'}}
 rows=[]
 for c in spec:
  cid=c['id'];start=time.monotonic()
  m=make_case(work,parent,c,host,'first',{'seed':'DSG-D02-R2b-PUBLIC-CONSTRUCTION-DEMONSTRATION-v1','contexts':{}},common,v.preview)
  case=work/'cases'/host/cid;ev=evidence/cid;ev.mkdir();proj=ev/'projection'
  project(work,case,proj,host,runtime)
  # Subject evaluator receives allowlisted projection and exact B03 reference only.
  pre={'stage':fileset(case/'stage'),'protected':fileset(case/'protected'),'parent':fileset(parent),'projected':fileset(proj)}
  args=[sys.executable,'-B',str(HERE/'prevent.py'),'--projection',str(proj),'--parent',str(parent),'--parent-pins',str(HERE/'parent-pins.json')]
  x=subprocess.run(args,capture_output=True,timeout=60);y=subprocess.run(args,capture_output=True,timeout=60)
  post={'stage':fileset(case/'stage'),'protected':fileset(case/'protected'),'parent':fileset(parent),'projected':fileset(proj)}
  write(ev/'result.json',x.stdout);write(ev/'repeat-result.json',y.stdout);write(ev/'stderr.bin',x.stderr);write(ev/'repeat-stderr.bin',y.stderr)
  # Full original actual receipts retained outside subject, exact bytes and original aliases.
  # DEV-07 absent receipt escrow is never copied into subject; control receipt retained separately.
  control=ev/'control';control.mkdir()
  for n in ('construction-clean','typed-operation','launch-error','downstream-construction'):
   if cid=='DEV-07' and n=='construction-clean':continue # intentional absent receipt stays in control fixture, not exported
   q=case/'reviewer'/n
   if q.is_dir():
    dest=control/n;shutil.copytree(q,dest)
  dump(control/'stage-pre-post.json',dict(before=pre,after=post,observed_unchanged=pre==post,os_containment_claim=False))
  dump(control/'construction-summary.json',{k:m[k] for k in ('id','population','host','occurrence','operation','observation','execution_plan','native_observation','oracle_included')})
  try:r=json.loads(x.stdout);codes={n['code'] for n in r.get('findings',[])}
  except ValueError:r={};codes=set()
  ok=x.returncode==0 and y.returncode==0 and x.stdout==y.stdout and pre==post and required[cid]<=codes and r.get('correction_performed') is False
  if cid=='DEV-01':ok=ok and not codes and r.get('status')=='PRECONDITIONS_SATISFIED_WITHIN_OBSERVED_SCOPE'
  else:ok=ok and r.get('status') in ('BLOCKED','INDETERMINATE')
  row=dict(id=cid,checks_passed=ok,required_disclosed_findings=sorted(required[cid]),observed_findings=sorted(codes),status=r.get('status'),exit=x.returncode,repeat_exit=y.returncode,repeat_byte_equal=x.stdout==y.stdout,observed_read_only=pre==post,elapsed_seconds=round(time.monotonic()-start,3))
  rows.append(row);dump(evidence/'case-results.json',rows);print(cid,row['checks_passed'],row['observed_findings'],flush=True)
 # Engineering-only incumbent regression suite, once each host, not independent acceptance.
 reg=[]
 if not v.preview and not v.reuse_parent_regression_run:
  for gate in ('G1','G2-G5'):
   out=evidence/'regression'/gate;out.parent.mkdir(exist_ok=True)
   p=subprocess.run([sys.executable,'-B',str(parent/'qualify.py'),'--gate',gate,'--out',str(out)],capture_output=True,timeout=180)
   write(evidence/'regression'/f'{gate}-stdout.bin',p.stdout);write(evidence/'regression'/f'{gate}-stderr.bin',p.stderr);reg.append(dict(gate=gate,exit=p.returncode,gate_result=json.loads((out/'gate_result.json').read_bytes()) if (out/'gate_result.json').is_file() else None))
 dump(evidence/'regression-results.json',reg if not v.reuse_parent_regression_run else {'reused_exact_parent_regression_run':v.reuse_parent_regression_run,'parent_source_unchanged':filemap(parent)==f['members'],'not_rerun':True})
 dump(evidence/'summary.json',dict(cases=len(rows),passed=sum(x['checks_passed'] for x in rows),regressions=reg,independent_qualification=False,containment_proven=False,parent_unchanged=filemap(parent)==f['members']))
 dump(evidence/'manifest.json',filemap(evidence))
 return 0 if all(x['checks_passed'] for x in rows) and all(x['exit']==0 for x in reg) else 1
if __name__=='__main__':raise SystemExit(main())
