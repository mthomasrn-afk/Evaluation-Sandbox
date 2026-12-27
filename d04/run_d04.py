#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Disclosed D04 evidence replay verification, no D03 execution."""
import argparse,collections,copy,json,os,platform,shutil,subprocess,sys,time
from pathlib import Path
from localize import canon,identity,localize,strict
HERE=Path(__file__).resolve().parent
def write(p,b):p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
def dump(p,x):write(p,canon(x))
def snapshot(p):return {x.relative_to(p).as_posix():identity(x.read_bytes()) for x in sorted(p.rglob('*')) if x.is_file()}
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--host',required=True,choices=['ubuntu-24.04','windows-2022']);ap.add_argument('--artifact',type=Path,required=True);ap.add_argument('--manifest',type=Path,required=True);ap.add_argument('--parent',type=Path,required=True);ap.add_argument('--parent-pins',type=Path,required=True);ap.add_argument('--out',type=Path,required=True);ap.add_argument('--preview',action='store_true');a=ap.parse_args()
 host=a.host;root=a.out.resolve();root.mkdir(parents=True,exist_ok=False);ev=root/'evidence';ev.mkdir();inputs=root/'scoped-inputs';inputs.mkdir()
 if not a.preview:assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('x86_64','amd64') and (os.name=='nt')==(host=='windows-2022') and os.environ.get('GITHUB_RUN_ID')
 sources=strict((HERE/'source-pins.json').read_bytes());assert all(identity((HERE/n).read_bytes())==pin for n,pin in sources.items())
 rt=dict(host_label=host,python=platform.python_version(),arch=platform.machine(),actual_os=platform.platform(),image_os=os.environ.get('ImageOS'),image_version=os.environ.get('ImageVersion'),native_run_id=os.environ.get('GITHUB_RUN_ID'),checkout_commit=os.environ.get('GITHUB_SHA'),executable=identity(Path(sys.executable).read_bytes()),source_identities=sources,preview=a.preview)
 dump(ev/'runtime.json',rt);reg=strict((HERE/(host+'-anchors.json')).read_bytes());mb=a.manifest.read_bytes();assert identity(mb)==reg['original_manifest_identity'];m=strict(mb)
 pins=strict(a.parent_pins.read_bytes());parent=a.parent.resolve();parent_before=snapshot(parent);assert parent_before==pins['members']
 rows=[];reports={}
 for cid,anchor in sorted(reg['anchors'].items()):
  case=inputs/cid;case.mkdir()
  # Only allowlisted projection and result; never copy full artifact or reviewer/control.
  for n,pin in sorted(anchor['files'].items()):
   assert m[cid+'/'+n]==pin
   b=(a.artifact/cid/n).read_bytes();assert identity(b)==pin;write(case/n,b)
  apath=root/'anchors'/(cid+'.json');dump(apath,anchor);before=snapshot(case)
  times=[];results=[]
  for _ in range(3):
   t=time.perf_counter_ns();r=localize(case,anchor,parent,pins);results.append(canon(r));times.append(time.perf_counter_ns()-t)
  t=time.perf_counter_ns();cli=subprocess.run([sys.executable,'-B',str(HERE/'localize.py'),'--case',str(case),'--anchor',str(apath),'--parent',str(parent),'--parent-pins',str(a.parent_pins)],capture_output=True,timeout=60);cli_ns=time.perf_counter_ns()-t
  assert cli.returncode==0 and results[0]==results[1]==results[2]==cli.stdout and before==snapshot(case)
  r=strict(cli.stdout);reports[cid]=r
  # Public disclosed engineering assertions only; not candidate dispatch or independent oracle.
  loc=r['first_divergence']['locators'];status=r['first_divergence']['status'];f=r['findings'];codes={x['code'] for x in f};kind={x['kind'] for x in r['relationships']}
  assert r['correction_performed'] is False and r['qualifies'] is False and r['root_cause']['status']=='UNKNOWN' and r['history']['prior_corrections']==[] and r['history']['failed_approaches']==[]
  if cid=='DEV-01':ok=r['status']=='NO_DIVERGENCE_OBSERVED' and not f
  elif cid=='DEV-02':ok=loc==['input/request.json#/input/quantity'] and status=='FIRST_OBSERVED_BOUNDARY' and 'BOUND_TYPED_OPERAND_AND_REFUSAL'in kind and {'PROCESS_NONZERO','SUBJECT_REFUSED','TYPE_INTEGER_REQUIRED'}<=codes
  elif cid=='DEV-03':ok=loc==['input/dependency.bin'] and 'DEPENDENCY_IDENTITY_MISMATCH'in codes
  elif cid=='DEV-04':ok=len(loc)==1 and loc[0].startswith('derived/plan.json@byte:') and f[0]['detail']['byte_comparison']['total_different_bytes']==1
  elif cid=='DEV-05':ok=status=='BOUNDED_CANDIDATES' and set(loc)=={'derived/identity.json','derived/spec.json#/application/display_name'} and all(x['certainty']=='ESTABLISHED_DIVERGENCE' for x in f)
  elif cid=='DEV-06':ok=loc==['upstream/spec.json#/application/display_name'] and 'RECEIPTED_UPSTREAM_INPUT_TO_OBSERVED_OUTPUT' in kind and status=='FIRST_OBSERVED_BOUNDARY'
  elif cid=='DEV-07':ok=r['status']=='INSUFFICIENT_EVIDENCE' and status=='UNKNOWN' and loc==[] and not r['operations']
  elif cid=='DEV-08':ok=loc==['absent/no-such-executable.exe'] and any(x['launch_error'] and x['process_exit'] is None and x['subject'] is None for x in r['operations'])
  elif cid=='DEV-09':ok=loc==['input/verification-conflict.json'] and 'CONTRADICTORY_VERIFICATION_REQUIREMENT'in codes
  elif cid=='DEV-10':ok=loc==['operation/observed_parent'] and r['artifact_context']['observed_parent_synthetic'] is True
  elif cid=='DEV-11':ok=status=='BOUNDED_CANDIDATES' and any(x.startswith('derived/plan.json@byte:') for x in loc) and 'synthetic_verification_control'in loc and any(x.get('detail',{}).get('actual_postcheck_executed') is False for x in f)
  elif cid=='DEV-12':ok=loc==['operation/requested_out'] and 'WRITE_SCOPE_CONFLICT'in codes
  else:raise AssertionError(cid)
  row=dict(case_id=cid,passed=ok,report_status=r['status'],first_divergence=status,first_locators=loc,findings=len(f),relationships=len(r['relationships']),d03_bytes=(case/'result.json').stat().st_size,report_bytes=len(cli.stdout),report_sha256=identity(cli.stdout)['sha256'],in_process_ns=times,cli_process_ns=cli_ns,repeat_byte_equal=True,read_only_observed=True,root_cause='UNKNOWN',verified_input_files=r['input_binding']['verified_files'])
  rows.append(row);write(ev/'reports'/(cid+'.json'),cli.stdout);dump(ev/'case-measurements.json',rows);print(cid,ok,status,loc,flush=True)
 # Synthetic engineering-only controls based on actual public DEV evidence, not candidate qualification.
 controls=[]
 def reanchor(case,cid,anchor):
  x=copy.deepcopy(anchor);x['case_id']=cid;x['files']=snapshot(case);return x
 def clone(cid,name):
  p=root/'controls'/name;shutil.copytree(inputs/cid,p);return p
 def result(p,anchor):return localize(p,anchor,parent,pins)
 def save(name,r,condition):
  assert condition,name;dump(ev/'controls'/(name+'.json'),r);controls.append({'name':name,'passed':True,'synthetic_control':True})
 c=clone('DEV-02','tampered-raw');f=c/'projection/raw/typed-operation/stdout.bin';f.write_bytes(f.read_bytes()+b' ');z=result(c,reg['anchors']['DEV-02']);save('tampered-raw',z,z['status']=='INSUFFICIENT_EVIDENCE' and z['first_divergence']['locators']==[])
 c=clone('DEV-02','missing-raw');(c/'projection/raw/typed-operation/stdout.bin').unlink();z=result(c,reg['anchors']['DEV-02']);save('missing-raw',z,z['status']=='INSUFFICIENT_EVIDENCE' and z['first_divergence']['locators']==[])
 c=clone('DEV-02','contradictory-process');r=strict((c/'result.json').read_bytes());next(x for x in r['observations'] if x['kind']=='process' and x['channel']=='typed-operation')['process_exit']=0;dump(c/'result.json',r);z=result(c,reanchor(c,'DEV-02',reg['anchors']['DEV-02']));save('contradictory-process',z,z['status']=='INSUFFICIENT_EVIDENCE' and z['first_divergence']['locators']==[])
 c=clone('DEV-06','absent-causal-link');p=strict((c/'projection/projection.json').read_bytes());r=strict((c/'result.json').read_bytes())
 next(x for x in p['process_observations'] if x['channel']=='downstream-construction')['observed_output_identities']=None
 q=next(x for x in r['observations'] if x['kind']=='process' and x['channel']=='downstream-construction');q['observed_output_identities']=None;q['observed_output_matches_current']=None
 dump(c/'projection/projection.json',p);pr=strict((c/'projection/projection-proof.json').read_bytes());pr['projection']={'locator':'projection.json',**identity((c/'projection/projection.json').read_bytes())};dump(c/'projection/projection-proof.json',pr);r['projection_identity']=identity((c/'projection/projection.json').read_bytes());dump(c/'result.json',r)
 z=result(c,reanchor(c,'DEV-06',reg['anchors']['DEV-06']));save('absent-causal-link',z,z['first_divergence']['status']=='BOUNDED_CANDIDATES' and not z['relationships'])
 c=clone('DEV-02','renamed-subject');p=strict((c/'projection/projection.json').read_bytes());r=strict((c/'result.json').read_bytes());p['case_id']='UNSEEN-SYNTHETIC-ID';r['case_id']=p['case_id'];dump(c/'projection/projection.json',p);pr=strict((c/'projection/projection-proof.json').read_bytes());pr['projection']={'locator':'projection.json',**identity((c/'projection/projection.json').read_bytes())};dump(c/'projection/projection-proof.json',pr);r['projection_identity']=identity((c/'projection/projection.json').read_bytes());dump(c/'result.json',r)
 z=result(c,reanchor(c,p['case_id'],reg['anchors']['DEV-02']));prior=reports['DEV-02'];save('renamed-subject',z,all(z[k]==prior[k] for k in ('status','first_divergence','findings','relationships','root_cause')))
 assert parent_before==snapshot(parent)
 dump(ev/'controls.json',controls);dump(ev/'summary.json',dict(cases=len(rows),passed=sum(x['passed'] for x in rows),localized=sum(x['report_status']=='LOCALIZED_BOUNDED' for x in rows),first_boundary=sum(x['first_divergence']=='FIRST_OBSERVED_BOUNDARY' for x in rows),bounded_candidates=sum(x['first_divergence']=='BOUNDED_CANDIDATES' for x in rows),insufficient=sum(x['report_status']=='INSUFFICIENT_EVIDENCE' for x in rows),no_divergence=sum(x['report_status']=='NO_DIVERGENCE_OBSERVED' for x in rows),root_cause_unknown=len(rows),controls=len(controls),parent_unchanged=True,d03_executions=0,repair_executions=0,native_containment_proven=False))
 dump(ev/'manifest.json',snapshot(ev))
 return 0 if all(x['passed'] for x in rows) else 1
if __name__=='__main__':raise SystemExit(main())
