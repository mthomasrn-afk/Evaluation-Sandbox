#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native disclosed acquisition demonstration; no correction replay."""
import base64,datetime,hashlib,io,json,os,platform,re,stat,subprocess,sys,tempfile,time,zipfile
from pathlib import Path
from knowledge import V,CJ,H,sha,pin,parse,read_pin
HERE=Path(__file__).resolve().parent;ROOT=Path(os.environ['RUNNER_TEMP'])/'dsg-d06-evidence';ROOT.mkdir(exist_ok=False)
BEFORE='42adcaa46bead846553f6dd1c329c055777107c5';AFTER='4c56ebcffb819c51c30f9a67985ae56be9d120e4';D04='418d6d07ae529677fd43b8991a3b522d50fc4893'
def put(p,b):
 q=ROOT/p;q.parent.mkdir(parents=True,exist_ok=True);q.write_bytes(b);return pin(ROOT,p)
def write(p,o):return put(p,CJ(o)+b'\n')
def git(*args):return subprocess.check_output(['git',*args],cwd=HERE.parent,stderr=subprocess.PIPE)
def snapshot(p):return {a.relative_to(p).as_posix():dict(bytes=a.stat().st_size,sha256=H(a.read_bytes())) for a in sorted(p.rglob('*')) if a.is_file()}
def source_change():
 # Existing Git CLI performs exact readback. No checkout or execution of historical code.
 assert git('rev-parse',AFTER+'^').decode().strip()==BEFORE
 names=git('diff','--name-only',BEFORE,AFTER).decode().splitlines();assert names
 tree0=git('rev-parse',BEFORE+'^{tree}').decode().strip();tree1=git('rev-parse',AFTER+'^{tree}').decode().strip()
 def identity(c,p):return H(git('show',c+':'+p))
 files=[dict(path=p,before_sha256=identity(BEFORE,p),after_sha256=identity(AFTER,p)) for p in names]
 protected={p:identity(BEFORE,p) for p in ['alm/reconcile.py','alm/Contract.json','alm/Examples-R2.json.gz.b64','.github/workflows/sf-alm-01-a03-r2.yml']}
 assert all(identity(AFTER,p)==h for p,h in protected.items())
 diff=put('source-change.diff',git('diff','--no-color','--no-ext-diff','--no-renames',BEFORE,AFTER))
 data=dict(before_commit=BEFORE,before_tree=tree0,after_commit=AFTER,after_tree=tree1,after_parent=BEFORE,changed_files=files,diff_sha256=diff['sha256'],protected_identities=protected,protected_unchanged=True,verified_git_objects=True,provenance='Actual public Git objects; explicit supervised change observed in prior engineering workflow. No source execution.')
 return write('git-change.json',data),diff,data
RESULTS=[];MEASURE=[]
def call(op,req,label,expect=None):
 request=write('requests/'+label+'.json',req);cmd=[sys.executable,'-B',str(HERE/'knowledge.py'),op,'--root',str(ROOT),'--request',str(ROOT/request['path'])]
 before=snapshot(ROOT);t=time.perf_counter_ns();a=subprocess.run(cmd,cwd=ROOT,capture_output=True);elapsed=time.perf_counter_ns()-t;b=subprocess.run(cmd,cwd=ROOT,capture_output=True);after=snapshot(ROOT)
 assert a.stdout==b.stdout and a.returncode==b.returncode and before==after,(label,a.stderr,b.stderr)
 result=parse(a.stdout);p=put('responses/'+label+'.json',a.stdout);put('responses/'+label+'.stderr',a.stderr)
 good=expect is None or expect(result);RESULTS.append(dict(case=label,operation=op,exit=a.returncode,status='PASS' if good else 'FAIL',response=p,request=request,repeat_byte_equal=True,read_only=True,observed_elapsed_ns=elapsed))
 if not good:print(label,'FAIL',result,flush=True)
 return result,p
def main():
 b=base64.b64decode((HERE/'evidence.zip.b64').read_bytes());z=zipfile.ZipFile(io.BytesIO(b));assert z.testzip() is None
 for n in z.namelist():
  assert '..' not in n.split('/') and not n.startswith('/');put('historical/'+n,z.read(n))
 manifest=pin(ROOT,'historical/MANIFEST.json');rows=parse(read_pin(ROOT,manifest))
 assert set(z.namelist())==set(rows)|{'MANIFEST.json'}
 for n,a in rows.items():read_pin(ROOT,dict(path='historical/'+n,bytes=a['bytes'],sha256=a['sha256']))
 source,diff,change=source_change()
 # Recompute authoritative scoped roster from the actual committed declarations, never from result rows.
 roster_bytes=subprocess.check_output([sys.executable,'-B',str(HERE/'build_regression_roster.py')],cwd=HERE.parent)
 assert roster_bytes==(HERE/'regression_roster.json').read_bytes();roster_pin=put('authoritative-regression-roster.json',roster_bytes)
 records=[];packets={};rec_map={};contexts={}
 now=datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0);ts=lambda t:t.strftime('%Y-%m-%dT%H:%M:%SZ')
 start=ts(now);end=ts(now+datetime.timedelta(minutes=10))
 for host in ('ubuntu-24.04','windows-2022'):
  f=lambda phase,name:pin(ROOT,'historical/'+host+'/'+phase+'/'+name)
  ev={phase+'_'+k:f(phase,n) for phase in ('before','after') for k,n in [('receipt','receipt.json'),('observations','observations.json'),('declaration','declaration.json'),('result','actual.json')]}
  ev.update(before_log=f('before','job-log-excerpt.txt'),before_population=f('before','partial-results.json'),after_runtime=f('after','runtime.json'),after_population=f('after','all-results.json'),git_change=source,diff=diff,historical_manifest=manifest)
  packet=dict(version=V,evidence=ev);packets[host]=packet;pp=write('packets/'+host+'.json',packet)
  r,rp=call('acquire',packet,'acquire-'+host,lambda x:x.get('lifecycle')=='VERIFIED' and x.get('automatic_repair_authorized') is False)
  if r.get('lifecycle')!='VERIFIED':raise ValueError('genuine acquisition failed: '+str(r))
  rec_map[host]=r;records.append(dict(packet=pp,record=rp))
 # Actual historical case re-observation and acquisition of exact prior context; near-match test is
 # not another actual failing operation and never executes historical correction code.
 for host in ('ubuntu-24.04','windows-2022'):
  ev=packets[host]['evidence'];r=rec_map[host];a=r['applicability']
  def state(label,side='before',stale=False):
   return write('states/'+label+'.json',dict(version=V,verified=True,observed_at=start,valid_until=ts(now-datetime.timedelta(seconds=1)) if stale else end,failure_receipt_sha256=ev['before_receipt']['sha256'],declaration_sha256=a['declaration_sha256'],environment=a['environment'],preimage={x['path']:x[side+'_sha256'] for x in change['changed_files']},dependencies=change['protected_identities'],source_change=source,snapshot=side,identity_evidence=[source,diff,ev['before_log'],ev['after_runtime']]))
  def q(st):return dict(version=V,failure_receipt=ev['before_receipt'],observations=ev['before_observations'],declaration=ev['before_declaration'],state_evidence=st,as_of=start)
  query=q(state(host+'-exact'))
  request=dict(version=V,query=query,records=records,invalidations=[])
  x,xp=call('retrieve',request,'retrieve-'+host,lambda x:x['status']=='EXACT_VERIFIED_RECOMMENDATION' and [m['correction_id'] for m in x['matches']]==[r['correction_id']])
  # Duplicate copy, near-match exact changed source preimage, stale proof, missing proof, invalidation and modified record.
  call('retrieve',dict(request,records=records+[records[0]]),'dedupe-'+host,lambda x:x['status']=='EXACT_VERIFIED_RECOMMENDATION' and len(x['matches'])==1 and x['duplicate_records']==1)
  call('retrieve',dict(request,query=q(state(host+'-near','after'))),'near-'+host,lambda x:x['status']=='NO_EXACT_APPLICABILITY' and 'PREIMAGE_MISMATCH' in x['contraindications'])
  call('retrieve',dict(request,query=q(state(host+'-stale',stale=True))),'stale-'+host,lambda x:x['status']=='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE')
  missing=dict(query);missing['state_evidence']=dict(query['state_evidence'],sha256='0'*64)
  call('retrieve',dict(request,query=missing),'incomplete-'+host,lambda x:x['status']=='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE')
  inv=write('states/'+host+'-invalidation.json',dict(version=V,verified=True,record_id=r['correction_id'],reason='Synthetic test of explicit invalidation from actual changed source identities; not historic lifecycle promotion',evidence=[source,diff]))
  call('retrieve',dict(request,invalidations=[inv]),'invalidate-'+host,lambda x:x['status']=='ABSTAIN_INVALIDATED' and not x['matches'] and 'INVALIDATED' in x['contraindications'])
  corrupt=dict(r,root_cause='unsubstantiated');cp=write('states/'+host+'-contradictory-record.json',corrupt)
  call('retrieve',dict(request,records=records+[dict(packet=records[0 if host=='ubuntu-24.04' else 1]['packet'],record=cp)]),'conflict-'+host,lambda x:x['status']=='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE' and not x['matches'])
  # Tampered raw pin: must refuse acquisition; do not fabricate negative correction history.
  mod=dict(packets[host],evidence=dict(ev,before_receipt=dict(ev['before_receipt'],sha256='0'*64)))
  call('acquire',mod,'tampered-'+host,lambda x:x['status']=='ABSTAIN_INVALID_OR_INCOMPLETE_EVIDENCE')
  # Compact model-facing projection over observed receipt and exact retrieval; separately on an actual D04 report.
  rp=write('requests/projection-retrieval-'+host+'.json',request)
  proj,pp=call('project',dict(version=V,report=ev['before_receipt'],retrieval=rp),'project-acquisition-'+host,lambda x:x['correction_references'][0]['correction_id']==r['correction_id'] and x['root_cause']=='UNKNOWN')
  detail,dp=call('detail',dict(version=V,projection=pp,pointer='/actual/reasons'),'detail-acquisition-'+host,lambda x:x['value_sha256']==sha(parse(read_pin(ROOT,ev['before_receipt']))['actual']['reasons']))
  report=pin(ROOT,'historical/'+host+'/d04-report.json')
  pr,prp=call('project',dict(version=V,report=report),'project-d04-'+host,lambda x:x['root_cause']['status']=='UNKNOWN' and x['correction_references']==[] and x['locations'][0]['observed']!=x['locations'][0]['required'])
  dt,dtp=call('detail',dict(version=V,projection=prp,pointer='/operations'),'detail-d04-'+host,lambda x:x['value_sha256']==sha(parse(read_pin(ROOT,report))['operations']))
  call('detail',dict(version=V,projection=prp,pointer='/__not_allowed__'),'detail-refused-'+host,lambda x:x['status']=='ABSTAIN_INVALID_OR_INCOMPLETE_EVIDENCE')
  contexts[host]=dict(request=request,query=query,projection=proj,projection_pin=pp,retrieval_pin=rp,packet=packets[host],query_state=parse(read_pin(ROOT,query['state_evidence'])))
  MEASURE.append(dict(host=host,separate_retrieval_generated_bytes=xp['bytes'],acquisition_combined_with_separate_retrieval_bytes=pp['bytes']+dp['bytes']+xp['bytes'],observed_model_facing_delivery='UNKNOWN; generated payloads only',retained_source_receipt_bytes=ev['before_receipt']['bytes'],acquisition_default_model_facing_generated_bytes=pp['bytes'],acquisition_additional_generated_bytes=dp['bytes'],acquisition_total_generated_bytes=pp['bytes']+dp['bytes'],acquisition_retrieval_operations=2,d04_full_report_bytes=report['bytes'],d04_default_generated_bytes=prp['bytes'],d04_additional_generated_bytes=dtp['bytes'],d04_total_generated_bytes=prp['bytes']+dtp['bytes'],d04_retrieval_operations=2,observed_LLM_consumption='UNKNOWN'))
  # Draft additive FBEP Learning Fold / Failure Registry projection. Existing top-level FCS schema, no canonical write.
  record=records[0 if host=='ubuntu-24.04' else 1]['record'];receipt=dict(schema_version='1.0.0',pattern_id='PROJ0072-FBEP-001',build_id='DSG-D06-disclosed',stage_id='FBEP-5-LEARNING-FOLD',stage_sequence=5,status='COMPLETED',authority=dict(project_id='DSG-01',authority_state='RECOVERED',operation_authority_ref='D06 bounded engineering release; not promotion'),inputs=[dict(name='observed correction evidence',identity=ev['before_receipt']['sha256'],locator=ev['before_receipt']['path'])],outputs=[dict(name='bounded correction evidence record',identity=record['sha256'],locator=record['path'],correction_record=dict(id=r['correction_id'],lifecycle=r['lifecycle'],operational_promotion=False))],evidence=dict(external_run_ids=[r['before']['run']['run_id'],r['after']['run']['run_id']],evidence_locators=[record['path'],source['path']],correction_lineage=[ev['before_receipt'],ev['after_receipt'],source]),disposition=dict(value='VERIFIED_ORIGINAL_CORRECTION_ONLY',basis='Actual original failure, supervised source change, verified postcondition and targeted native regression; no automatic repair'),resume=dict(completed_stage='FBEP-5-LEARNING-FOLD',next_stage='FBEP-6-CLOSEOUT-CONTINUITY',replay_required=False),conversation_summary='Synthetic engineering evidence projection, no canonical registry mutation.')
  write('learning-fold-'+host+'.json',receipt)
  write('failure-registry-projection-'+host+'.json',dict(failure_id=r['correction_id'],signature=r['failure_signature'],status='PROPOSED_VERIFIED_ORIGINAL_CORRECTION',classification='ENGINEERING_HARNESS_CORRECTION',subject='synthetic disclosed lifecycle qualification',project='SF-ALM-01',environment_refs=[r['applicability']['environment']],evidence_refs=[record,source,diff],root_cause_or_best_evidence='UNKNOWN; exact failure boundary and supervised diff observed',lesson='Require exact continuing dependency custody evidence and do not parse arbitrary raw survivor bytes as JSON',regression_guard=r['required_verification'],retry_policy='supervised only; no automatic correction',revalidation_condition=r['contraindications'],canonical_update=False))
 # Exact five additional independent adverse controls; perturb disposable copies only.
 original_count=len(RESULTS);assert original_count==28
 u=contexts['ubuntu-24.04'];w=contexts['windows-2022'];ev=u['packet']['evidence']
 real_population=parse(read_pin(ROOT,ev['after_population']));one=[x for x in real_population if x['case']=='R1-02-control'];assert len(one)==1
 def population_request(label,population):
  fake=write('historical/adverse/'+label+'-population.json',population)
  original_manifest=parse(read_pin(ROOT,ev['historical_manifest']))
  old=original_manifest[ev['after_population']['path'][len('historical/'):]]
  fake_manifest=dict(original_manifest);fake_manifest[fake['path'][len('historical/'):]]=dict(bytes=fake['bytes'],sha256=fake['sha256'],origin=old['origin'])
  mp=write('historical/adverse/'+label+'-manifest.json',fake_manifest)
  return dict(u['packet'],evidence=dict(ev,after_population=fake,historical_manifest=mp))
 denied=lambda x:x.get('status')=='ABSTAIN_INVALID_OR_INCOMPLETE_EVIDENCE' and x.get('automatic_repair_authorized') is False
 call('acquire',population_request('F01',one),'F01',lambda x:denied(x) and 'INCOMPLETE_REGRESSION_ROSTER' in x.get('reason',''))
 def qstate(label,changes):
  state=dict(u['query_state'],**changes);p=write('states/adverse-'+label+'.json',state)
  return dict(u['request'],query=dict(u['query'],state_evidence=p))
 call('retrieve',qstate('F02',dict(identity_evidence=[])),'F02',lambda x:x['status']=='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE' and not x['matches'])
 call('project',dict(version=V,report=ev['before_receipt'],retrieval=w['retrieval_pin']),'F03',lambda x:not x['correction_references'] and 'PROJECTED_FAILURE_QUERY_CONTEXT_MISMATCH' in x['contraindications'])
 call('project',dict(version=V,report=ev['before_receipt']),'F04',lambda x:not x['correction_references'] and 'no verified correction relationship established' in x['relationships'] and x['root_cause']=='UNKNOWN')
 forged=dict(u['projection'],detail_fields=u['projection']['detail_fields']+['/actual/as_of'])
 forged_pin=write('states/adverse-F05-projection.json',forged)
 call('detail',dict(version=V,projection=forged_pin,pointer='/actual/as_of'),'F05',lambda x:denied(x) and 'authoritative disclosure policy' in x.get('reason',''))
 # Necessary boundary controls: duplicate/missing roster row, substituted ID,
 # altered disposition, role substitution and claimed foreign environment.
 duplicate=[*real_population[:-1],real_population[0]]
 call('acquire',population_request('duplicate',duplicate),'F01-boundary-duplicate',lambda x:denied(x) and 'duplicate=' in x.get('reason',''))
 replaced=[*real_population[:-1],dict(real_population[-1],case='unapproved-substitute')]
 call('acquire',population_request('substitution',replaced),'F01-boundary-substitution',lambda x:denied(x) and 'unexpected=unapproved-substitute' in x.get('reason',''))
 wrong=[dict(x,actual_disposition='BLOCKED') if x['case']=='R1-02-control' else x for x in real_population]
 call('acquire',population_request('wrong-disposition',wrong),'F01-boundary-disposition',lambda x:denied(x) and 'REGRESSION_RESULT_UNVERIFIED' in x.get('reason',''))
 ident=list(u['query_state']['identity_evidence']);ident[2]=w['query_state']['identity_evidence'][2]
 call('retrieve',qstate('role-swap',dict(identity_evidence=ident)),'F02-boundary-role-swap',lambda x:x['status']=='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE' and not x['matches'])
 call('retrieve',qstate('environment-claim',dict(environment=w['query_state']['environment'])),'F02-boundary-environment',lambda x:x['status']=='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE' and not x['matches'])
 assert len(RESULTS)==38
 write('summary.json',dict(version=V,results=RESULTS,passed=sum(x['status']=='PASS' for x in RESULTS),total=len(RESULTS),denominators=dict(original=28,corrective_adverse=5,boundary=5),authoritative_regression_roster=roster_pin,measurements=MEASURE,actual_correction_records=records,retained_selected_historical_evidence_bytes=sum(v['bytes'] for v in rows.values()),source_diff_bytes=diff['bytes'],record_bytes=sum(x['record']['bytes'] for x in records),actual_unsuccessful_acquisition='NOT_DEMONSTRATED: genuine initial failure retained; no failed supervised correction of subject available; transient later backend failure not a failed correction',runtime=dict(host=platform.system(),machine=platform.machine(),python=platform.python_version(),run_id=os.environ.get('GITHUB_RUN_ID'),commit=os.environ.get('GITHUB_SHA'),image=os.environ.get('ImageVersion'))))
 write('MANIFEST.json',snapshot(ROOT));print(json.dumps(dict(total=len(RESULTS),passed=sum(x['status']=='PASS' for x in RESULTS),measurements=MEASURE),sort_keys=True))
 return 0 if all(x['status']=='PASS' for x in RESULTS) else 1
if __name__=='__main__':raise SystemExit(main())
