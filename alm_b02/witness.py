"""Fresh worker job; run exact supplied capture/verify procedure, no candidate invocation."""
import datetime,json,os,platform,subprocess,sys,shutil
from pathlib import Path
from prepare_r1 import files,walk,identity
def now():return datetime.datetime.now(datetime.timezone.utc).isoformat()
def write(p,x):p.write_text(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n',encoding='utf-8',newline='\n')
p=Path(__file__).resolve().parent;payload=p/'payload';plan=p/'plan.json';v=json.loads(plan.read_bytes())
e=Path(os.environ['RUNNER_TEMP'])/'b02-witness';e.mkdir()
# workflow did not check out repository or historical fixture tree. Downloaded only this case's exact transfer.
m=json.loads((p/'transport-manifest.json').read_bytes());actual=files(p);actual.pop('transport-manifest.json')
assert actual==m
assert sys.version_info[:3]==(3,12,10)
is_live='candidate_locator' in v
# Actual Windows hidden flag must be re-established after artifact transport; does not change file bytes.
if is_live and v['case_id']=='B02-05' and os.name=='nt':
 import ctypes,stat
 target=payload/v['expected_single_location'];assert ctypes.windll.kernel32.SetFileAttributesW(str(target),target.stat().st_file_attributes|stat.FILE_ATTRIBUTE_HIDDEN)
# Read exact transport manifest from predecessor job and preserve presence/absence evidence.
write(e/'isolation-observations.json',dict(case_id=v['case_id'],view=v.get('view','live'),native_run_id=os.environ['GITHUB_RUN_ID'],job=os.environ['GITHUB_JOB'],actual_os=platform.platform(),python=platform.python_version(),architecture=platform.machine(),actual_utc=now(),workspace=str(Path(os.environ['GITHUB_WORKSPACE'])),workspace_entries=sorted(x.name for x in Path(os.environ['GITHUB_WORKSPACE']).iterdir()),fresh_job_no_repository_checkout=True,transfer_manifest=identity(p/'transport-manifest.json'),transfer_all_files=actual,live_or_recovery_scope_before=walk(payload),scope_path=str(payload),control_metadata_and_scripts_outside_payload=True,transfer_archive_present_on_worker=False,full_fixture_tree_transferred=False,network_isolation_claim=False,os_access_enforcement_claim=False,reviewer_verified=False,limitation='Separate runner job and explicit transferred local files; no claim of global or network inaccessibility. Exact prepare_r1 helper includes documentary formula/input literals; reviewer adjudicates declared-input scope.'))
if is_live:
 # Original stage occurred in preparation runner. No ZIP artifact is stored in this worker; only staged current payload.
 cmd=[sys.executable,'-B',str(p/'live_scope.py'),'verify','--plan',str(plan),'--root',str(payload),'--witness',str(e/'live-witness.json')]
else:
 cmd=[sys.executable,'-B',str(p/'recover_r1.py'),'capture','--plan',str(plan),'--scope',str(payload),'--evidence',str(e/'recovery')]
before=files(payload);start=now();r=subprocess.run(cmd,cwd=payload,capture_output=True,timeout=120);end=now()
(e/'outer-stdout.bin').write_bytes(r.stdout);(e/'outer-stderr.bin').write_bytes(r.stderr)
write(e/'outer-process.json',dict(command=cmd,started_utc=start,ended_utc=end,exit_code=r.returncode,stdout=identity(e/'outer-stdout.bin'),stderr=identity(e/'outer-stderr.bin'),before=before,after=files(payload),plan=identity(plan),native_run_id=os.environ['GITHUB_RUN_ID']))
shutil.copyfile(plan,e/'plan.json');shutil.copyfile(p/'transport-manifest.json',e/'transport-manifest.json')
# Preserve evidence even on actual adverse subprocess exit; do not reinterpret or rerun.
write(e/'evidence-manifest.json',files(e))
print('Actual witness process exit',r.returncode,'reviewer verification deferred')
