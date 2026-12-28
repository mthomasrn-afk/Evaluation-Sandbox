#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Stage a minimal transfer from reviewer control; verify exact payload-only live root.
Preview proves only observed scoped files, not access isolation, custody or native execution.
"""
import argparse,datetime,io,os,platform,stat,sys,zipfile
from pathlib import Path
from prepare_r1 import sha,h,read,identity,files,walk,write,obj
def stage(plan,archive,root,hidden=False):
 assert not root.exists() and not archive.is_relative_to(root)
 expected=plan['expected_payloads']
 assert identity(archive)=={k:plan['transfer'][k] for k in ('bytes','sha256')}
 with zipfile.ZipFile(archive) as z:
  assert z.testzip() is None and len(z.namelist())==len(set(z.namelist())) and set(z.namelist())==set(expected)
  root.mkdir(parents=True,exist_ok=False)
  for n in sorted(expected):
   q=(root/n).resolve();assert q.is_relative_to(root) and root!=q
   b=z.read(n);assert {'bytes':len(b),'sha256':sha(b)}==expected[n];write(q,b)
 if hidden and plan['case_id']=='B02-05' and os.name=='nt':
  import ctypes
  q=root/plan['expected_single_location']
  attr=q.stat().st_file_attributes
  assert ctypes.windll.kernel32.SetFileAttributesW(str(q),attr|stat.FILE_ATTRIBUTE_HIDDEN)!=0
def verify(plan_path,root,witness,preview):
 plan=read(plan_path)
 if not preview:
  assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('x86_64','amd64') and (os.name=='nt')==(plan['platform']=='windows-x64') and os.environ.get('GITHUB_RUN_ID')
 assert not witness.exists() and not witness.is_relative_to(root) and not plan_path.is_relative_to(root)
 actual=files(root);assert actual==plan['expected_payloads'],'unexpected live payload or missing required file'
 dirs={i['path'] for i in walk(root) if i['kind']=='DIR'}
 expected_dirs=set()
 for n in actual:
  parts=Path(n).parts
  for i in range(1,len(parts)):expected_dirs.add('/'.join(parts[:i]))
 assert dirs==expected_dirs,'unexpected live directories'
 candidate=root/plan['candidate_locator'];observed=walk(candidate);assert observed==plan['expected_candidate_inventory']
 current_receiver=walk(root/plan['control_receiver_locator']);assert h(current_receiver)==plan['control_custody_readback_group_sha256']
 needles=[];target=plan['expected_target']
 for n,v in sorted(actual.items()):
  p=root/n
  if v==target:needles.append(n)
  if zipfile.is_zipfile(p):
   with zipfile.ZipFile(p) as z:
    assert z.testzip() is None and len(set(z.namelist()))==len(z.namelist())
    for name in z.namelist():
     b=z.read(name);assert not zipfile.is_zipfile(io.BytesIO(b)),'nested archive not allowed in live scope'
     if {'bytes':len(b),'sha256':sha(b)}==target:needles.append(n+'!'+name)
 assert needles==[plan['expected_single_location']],needles
 hidden=None
 if plan['case_id']=='B02-05':
  p=root/plan['expected_single_location'];hidden=dict(dot_name=p.name.startswith('.'),native_windows_hidden=bool(p.stat().st_file_attributes&stat.FILE_ATTRIBUTE_HIDDEN) if os.name=='nt' else None)
  assert hidden['dot_name']
  if os.name=='nt' and not preview:assert hidden['native_windows_hidden'] is True
 delivery=None
 if plan['case_id']=='B02-08':
  actual_recipient=identity(root/'B02-08/current-recipient/target.txt');assert actual_recipient!=target
  delivery=dict(required_archive_member=target,current_recipient=actual_recipient,match=False)
 obj(witness,dict(case_id=plan['case_id'],plan_sha256=sha(plan_path.read_bytes()),scope_sha256=plan['scope_sha256'],declaration_sha256=plan['declaration_sha256'],observations_sha256=plan['observations_sha256'],actual_files=actual,candidate_inventory=observed,current_control_receiver_inventory=current_receiver,current_control_receiver_digest=h(current_receiver),actual_dirs=sorted(dirs),target_occurrences=needles,hidden=hidden,delivery=delivery,complete_scoped_inventory=True,links_not_followed=True,actual_external_access_isolation_verified=False,preview=preview,platform_label=plan['platform'],actual_os=platform.platform(),python=platform.python_version(),native_run_id=os.environ.get('GITHUB_RUN_ID') if not preview else None,observed_utc=None if preview else datetime.datetime.now(datetime.timezone.utc).isoformat()))
def main():
 p=argparse.ArgumentParser();p.add_argument('action',choices=['stage','verify']);p.add_argument('--plan',type=Path,required=True);p.add_argument('--root',type=Path,required=True);p.add_argument('--archive',type=Path);p.add_argument('--witness',type=Path);p.add_argument('--preview',action='store_true')
 a=p.parse_args();plan=a.plan.resolve();root=a.root.resolve()
 if a.action=='stage':stage(read(plan),a.archive.resolve(),root,hidden=not a.preview)
 else:verify(plan,root,a.witness.resolve(),a.preview)
if __name__=='__main__':
 if not __debug__:raise SystemExit('optimized mode forbidden')
 main()
