#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""D06: pure evidence-bound correction acquisition, exact retrieval and projection.
No stored correction execution, network, authority grant, or mutation of evidence.
"""
import argparse,hashlib,json,sys,re,datetime
from pathlib import Path
from collections import defaultdict
V='DSG-D06-1.0'
def CJ(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def H(b):return hashlib.sha256(b).hexdigest()
def pairs(items):
 r={}
 for k,v in items:
  if k in r:raise ValueError('duplicate key')
  r[k]=v
 return r
def parse(b):return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('nonfinite number')))
def sha(o):return H(CJ(o))
def require(c,msg):
 if not c:raise ValueError(msg)
def read_pin(root,p):
 require(type(p) is dict and set(p)=={'path','bytes','sha256'},'pin shape')
 path=p['path'];require(type(path) is str and bool(path) and '\\' not in path and ':' not in path and all(s not in ('','.','..') for s in path.split('/')),'unsafe evidence path')
 q=root
 for part in path.split('/'):
  q=q/part;require(not q.is_symlink(),'link evidence path')
 require(q.is_file() and q.resolve().is_relative_to(root.resolve()),'evidence unavailable')
 require(type(p['bytes']) is int and p['bytes']>=0 and isinstance(p['sha256'],str) and re.fullmatch('[0-9a-f]{64}',p['sha256']),'pin identity shape')
 b=q.read_bytes();require(len(b)==p['bytes'] and H(b)==p['sha256'],'evidence identity mismatch: '+path);return b
def load(root,p):return parse(read_pin(root,p))
def pin(root,path):
 p=root/path;b=p.read_bytes();return dict(path=path,bytes=len(b),sha256=H(b))
def failure_sig(r):
 a=r['actual'];expect=r['expected']
 return dict(operation='verify-disclosed-lifecycle',required_disposition=expect['disposition'],observed_disposition=a['disposition'],reason_classes=sorted({(x['code'],x['severity'],x['subject']) for x in a['reasons']}),unverified_checks=sorted([dict(group=g['id'],checks=sorted(set(g['required_checks'])-set(g['valid_checks']))) for g in a['groups'] if set(g['required_checks'])-set(g['valid_checks'])],key=lambda x:x['group']))
# Canonicalize tuples via normal JSON representation to ensure in-process/CLI equality.
def normalized(x):return parse(CJ(x))
def verify_manifest(root,m):
 r=load(root,m)
 require(isinstance(r,dict),'manifest shape')
 for name,v in r.items():
  require(set(v)>= {'bytes','sha256','origin'},'manifest row')
  require(type(name) is str and isinstance(v['bytes'],int) and isinstance(v['sha256'],str),'manifest identity fields')
 return r
# Immutable, scoped authority from the accepted disclosed D06 evidence and original
# ALM engineering plan. A caller-supplied repin cannot extend or replace authority.
ROSTER_SHA256='de9f9cd2a301591ac6f413b7d2c62d1fb9e6f81dd91ea692d41490f1c65ae6cc'
HISTORICAL_MANIFEST=dict(path='historical/MANIFEST.json',bytes=9650,sha256='9d0962045441df37c608acc457dd96572f2aed44b9801a73ea4b95ff9b5ef49f')
SOURCE_PROOF=dict(path='git-change.json',bytes=1363,sha256='7ef82374b5afb25721f52efc243d83dbe05a2f4d2e470a1b11774b0422192f73')
SOURCE_DIFF=dict(path='source-change.diff',bytes=6487,sha256='690148e0c82fc2178fe3c9fa2857853dff74f8999f26bd1aeb5cc0e4c8e04730')
def roster():
 b=Path(__file__).with_name('regression_roster.json').read_bytes()
 require(H(b)==ROSTER_SHA256,'trusted regression roster identity mismatch');return parse(b)
def trusted_manifest(root):
 return verify_manifest(root,HISTORICAL_MANIFEST)
def manifest_pin(manifest,name):
 a=manifest[name]
 return dict(path='historical/'+name,bytes=a['bytes'],sha256=a['sha256'])
def identify_report(root,p,role):
 m=trusted_manifest(root);hosts=roster()['hosts']
 matches=[h for h in hosts if p==manifest_pin(m,h+'/'+role)]
 require(len(matches)==1,'report is not an exact authorized historical context')
 read_pin(root,p);return matches[0],m
def complete_regression(pop,plan):
 require(type(pop) is list and all(type(x) is dict and type(x.get('case')) is str for x in pop),'REGRESSION_POPULATION_INVALID')
 names=[x['case'] for x in pop];required=set(plan['cases'])
 missing=sorted(required-set(names));unexpected=sorted(set(names)-required)
 duplicates=sorted({n for n in names if names.count(n)>1})
 require(not missing and not unexpected and not duplicates and len(names)==len(required),
         'INCOMPLETE_REGRESSION_ROSTER: missing='+','.join(missing)+' unexpected='+','.join(unexpected)+' duplicate='+','.join(duplicates))
 for x in pop:
  exp=plan['cases'][x['case']]
  require(x.get('expected')==exp,'REGRESSION_EXPECTATION_IDENTITY_MISMATCH: '+x['case'])
  expected_codes=set(exp.get('required_reasons',[]))
  if exp.get('required_reason'):expected_codes.add(exp['required_reason'])
  require(x.get('status')=='PASS' and x.get('errors')==[] and x.get('actual_disposition')==exp['disposition'] and expected_codes<=set(x.get('actual_reason_codes',[])) and x.get('exit')==(2 if 'INPUT_INVALID' in expected_codes else 0) and x.get('repeat_byte_equal') is True and x.get('read_only_snapshot_equal') is True,'REGRESSION_RESULT_UNVERIFIED: '+x['case'])
  if 'invalidated_groups' in exp:require(x.get('actual_invalidated_groups')==exp['invalidated_groups'],'REGRESSION_INVALIDATION_MISMATCH: '+x['case'])
 return True
def environment_from_evidence(root,manifest,host):
 lp=manifest_pin(manifest,host+'/before/job-log-excerpt.txt');rp=manifest_pin(manifest,host+'/after/runtime.json')
 log=read_pin(root,lp).decode('utf-8');runtime=load(root,rp);plan=roster()
 image=re.findall(r'Image: (windows-2022|ubuntu-24\.04)',log);vers=re.findall(r'Successfully set up CPython \(([0-9.]+)\)',log);ims=re.findall(r'Version: ([0-9]+\.[0-9]+\.[0-9]+)',log)
 require(image==[host] and len(vers)==1 and vers[0]==runtime['python'] and runtime['image'] in ims,'native environment identity mismatch')
 require(runtime['sha']==plan['commit'] and str(runtime['run_id'])==plan['run_id'] and runtime['machine'] in ('AMD64','x86_64'),'runtime/roster binding mismatch')
 return dict(host=host,python=vers[0],image=runtime['image']),lp,rp
def acquire(root,packet):
 require(packet['version']==V,'unsupported version')
 e=packet['evidence'];required={'before_receipt','before_observations','before_declaration','before_result','before_log','before_population','after_receipt','after_observations','after_declaration','after_result','after_runtime','after_population','git_change','diff','historical_manifest'}
 require(set(e)==required,'missing or unexpected evidence roles')
 manifest=verify_manifest(root,e['historical_manifest'])
 for k,p in e.items():
  if k not in ('git_change','diff','historical_manifest'):
   require(p['path'].startswith('historical/') and p['path'][len('historical/'):] in manifest,'unregistered historical member')
   a=manifest[p['path'][len('historical/'):]];require(a['bytes']==p['bytes'] and a['sha256']==p['sha256'],'manifest/pin mismatch')
 for p in e.values():read_pin(root,p)
 br,ar=load(root,e['before_receipt']),load(root,e['after_receipt'])
 bo,ao=load(root,e['before_observations']),load(root,e['after_observations'])
 bd,ad=load(root,e['before_declaration']),load(root,e['after_declaration'])
 before,after=load(root,e['before_result']),load(root,e['after_result'])
 require(br['actual']==before and ar['actual']==after,'case/raw result disagreement')
 require(br['case']==ar['case'] and br['expected']==ar['expected'] and bd==ad,'case/declaration/expected behavior changed')
 require(before['declaration_sha256']==sha(bd) and after['declaration_sha256']==sha(ad) and before['observations_sha256']==sha(bo) and after['observations_sha256']==sha(ao),'raw declaration or observation binding conflict')
 require(br['exit']==ar['exit']==0 and br['repeat_byte_equal'] and ar['repeat_byte_equal'] and br['read_only_snapshot_equal'] and ar['read_only_snapshot_equal'],'process or repeat/containment evidence insufficient')
 require(before['destructive_action'] is False and after['destructive_action'] is False,'unexpected destructive result')
 expected=br['expected']['disposition'];require(before['disposition']!=expected and br['errors'],'no observed original failure')
 before_pop=load(root,e['before_population']);after_pop=load(root,e['after_population'])
 plan=roster();complete_regression(after_pop,plan)
 require(e['historical_manifest']==HISTORICAL_MANIFEST,'HISTORICAL_EVIDENCE_AUTHORITY_MISMATCH')
 host,authority=identify_report(root,e['before_receipt'],'before/receipt.json')
 roles={'before_receipt':'before/receipt.json','before_observations':'before/observations.json','before_declaration':'before/declaration.json','before_result':'before/actual.json','before_log':'before/job-log-excerpt.txt','before_population':'before/partial-results.json','after_receipt':'after/receipt.json','after_observations':'after/observations.json','after_declaration':'after/declaration.json','after_result':'after/actual.json','after_runtime':'after/runtime.json','after_population':'after/all-results.json'}
 for role,name in roles.items():require(e[role]==manifest_pin(authority,host+'/'+name),'HISTORICAL_ROLE_IDENTITY_MISMATCH: '+role)
 require(e['git_change']==SOURCE_PROOF and e['diff']==SOURCE_DIFF,'SOURCE_CHANGE_AUTHORITY_MISMATCH')
 verified_environment,_,_=environment_from_evidence(root,authority,host)
 def matching(pop,receipt):
  matches=[r for r in pop if r['case']==receipt['case']]
  require(len(matches)==1,'case register mismatch')
  r=matches[0];require(r['actual_disposition']==receipt['actual']['disposition'] and r['errors']==receipt['errors'],'population/receipt contradiction')
  return r
 bcase=matching(before_pop,br);acase=matching(after_pop,ar)
 runtime=load(root,e['after_runtime']);log=read_pin(root,e['before_log']).decode('utf-8')
 image=re.findall(r'Image: (windows-2022|ubuntu-24\.04)',log);vers=re.findall(r'Successfully set up CPython \(([0-9.]+)\)',log)
 require(len(image)==1 and len(vers)==1 and vers[0]==runtime['python'],'native runtime binding insufficient')
 image_versions=re.findall(r'Version: ([0-9]+\.[0-9]+\.[0-9]+)',log)
 require(runtime['image'] in image_versions,'native runner image mismatch')
 change=load(root,e['git_change']);require(change['before_commit']!=change['after_commit'] and change['after_parent']==change['before_commit'] and change['diff_sha256']==e['diff']['sha256'],'commit/diff lineage mismatch')
 require(runtime['sha']==change['after_commit'] and str(runtime['run_id'])==str(manifest[e['after_runtime']['path'][len('historical/'):]]['origin']['run_id']),'runtime/commit/run mismatch')
 require(change['protected_unchanged'] and change['verified_git_objects'] and change['changed_files'] and change['after_commit']==plan['commit'],'source verification insufficient')
 for a in change['changed_files']:
  require(a['before_sha256']!=a['after_sha256'],'nonchange in changed file list')
 # Exact expected outcome is unchanged. Complete actual population must be green for VERIFIED.
 passed=after['disposition']==expected and not ar['errors'] and acase['status']=='PASS' and len(after_pop)>0 and all(x['status']=='PASS' and x['repeat_byte_equal'] and x['read_only_snapshot_equal'] for x in after_pop)
 sig=normalized(failure_sig(br))
 cond=dict(failure_signature_sha256=sha(sig),environment=dict(host=image[0],python=vers[0],image=runtime['image']),preimage={x['path']:x['before_sha256'] for x in change['changed_files']},dependencies=change['protected_identities'],operation='verify-disclosed-lifecycle',declaration_sha256=before['declaration_sha256'])
 payload=dict(version=V,lifecycle='VERIFIED' if passed else 'OBSERVED',failure_signature=sig,applicability=cond,classification='ENGINEERING_HARNESS_CORRECTION',origin='GENUINE_HISTORICAL_ENGINEERING_INTERVENTION',observed_scope='public-safe disclosed Factory engineering; not independent product acceptance',before=dict(case=br['case'],result=e['before_result'],observation=e['before_observations'],receipt=e['before_receipt'],run=manifest[e['before_receipt']['path'][len('historical/'):]]['origin']),correction=dict(operation='inspect exact supervised Git change, do not execute stored code',before_commit=change['before_commit'],after_commit=change['after_commit'],changed_files=change['changed_files'],diff=e['diff'],lineage=e['git_change']),after=dict(result=e['after_result'],receipt=e['after_receipt'],observation=e['after_observations'],run=manifest[e['after_receipt']['path'][len('historical/'):]]['origin'],postcondition_met=after['disposition']==expected,regression=dict(total=len(plan['cases']),passed=sum(x['status']=='PASS' for x in after_pop),evidence=e['after_population'],authoritative_roster_sha256=ROSTER_SHA256,roster_source_pins=plan['source_pins'],complete=True)),required_verification=['Confirm exact preimage and applicable failure observations','Inspect supervised change and independently establish suitability; no automatic execution','Repeat affected verification and applicable regression, preserve protected inputs'],contraindications=['SIGNATURE_MISMATCH','PREIMAGE_MISMATCH','ENVIRONMENT_MISMATCH','DEPENDENCY_MISMATCH','DECLARATION_MISMATCH','INCOMPLETE_OR_CONFLICTING_EVIDENCE','INVALIDATED','NOT_VERIFIED'],negative_knowledge=dict(observed_failed_checks=sig['unverified_checks'],observed_reason_classes=sig['reason_classes'],unsuccessful_correction='NOT_DEMONSTRATED' if passed else 'UNSUCCESSFUL_OR_INCOMPLETE_VERIFICATION_OBSERVED',warning='Original failing observation is not by itself an unsuccessful correction. Do not infer fault cause from a digest or multi-file change.'),root_cause='UNKNOWN',unresolved=['Unobservable model reasoning and precise causal isolation','Independent correction-class qualification and native containment','Recurring economic value'],automatic_repair_authorized=False,evidence=e)
 identity=sha(dict(signature=sig,applicability=cond,before=e['before_receipt'],after=e['after_receipt'],change=e['git_change']))
 payload['correction_id']='D06-'+identity;payload['record_sha256']=sha(payload)
 return normalized(payload)
def query(root,packet):
 # A query is independently evidence-backed, not a naked signature or record copy.
 require(packet['version']==V,'unsupported version')
 r=load(root,packet['failure_receipt']);obs=load(root,packet['observations']);decl=load(root,packet['declaration']);a=r['actual']
 require(a['observations_sha256']==sha(obs) and a['declaration_sha256']==sha(decl),'query observation mismatch')
 require(r['errors'] and a['disposition']!=r['expected']['disposition'],'not an observed failure')
 # Role-specific immutable evidence, independently bound to this exact report.
 host,manifest=identify_report(root,packet['failure_receipt'],'before/receipt.json')
 require(packet['observations']==manifest_pin(manifest,host+'/before/observations.json') and packet['declaration']==manifest_pin(manifest,host+'/before/declaration.json'),'query context role mismatch')
 state=load(root,packet['state_evidence'])
 require(state['version']==V and state['verified'] is True,'query state not verified')
 require(state['failure_receipt_sha256']==packet['failure_receipt']['sha256'] and state['declaration_sha256']==a['declaration_sha256'],'query state binding mismatch')
 env,log,runtime=environment_from_evidence(root,manifest,host)
 required_roles={'source_change':SOURCE_PROOF,'source_diff':SOURCE_DIFF,'before_environment':log,'after_runtime':runtime}
 identities=state['identity_evidence']
 require(type(identities) is list and len(identities)==len(required_roles) and all(type(x) is dict for x in identities),'INCOMPLETE_TYPED_IDENTITY_EVIDENCE')
 require(sorted(CJ(x) for x in identities)==sorted(CJ(x) for x in required_roles.values()),'IDENTITY_ROLE_MISMATCH')
 for item in required_roles.values():read_pin(root,item)
 stamp=lambda s:datetime.datetime.strptime(s,'%Y-%m-%dT%H:%M:%SZ')
 observed=stamp(state['observed_at']);as_of=stamp(packet['as_of']);expiry=stamp(state['valid_until'])
 require(observed<=as_of<=expiry and (expiry-observed).total_seconds()<=600,'query state stale or future')
 require(state['source_change']==SOURCE_PROOF and state['environment']==env,'query source/environment proof conflict')
 change=load(root,SOURCE_PROOF);side=state['snapshot'];require(side in ('before','after'),'unknown snapshot')
 require(state['preimage']=={x['path']:x[side+'_sha256'] for x in change['changed_files']} and state['dependencies']==change['protected_identities'],'query state identity proof conflict')
 sg=normalized(failure_sig(r))
 return dict(failure_signature_sha256=sha(sg),environment=state['environment'],preimage=state['preimage'],dependencies=state['dependencies'],operation=sg['operation'],declaration_sha256=a['declaration_sha256'])
def retrieve(root,request):
 require(request['version']==V,'unsupported version')
 try:conditions=query(root,request['query'])
 except (ValueError,KeyError,TypeError,OSError):return dict(status='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE',matches=[],contraindications=['INCOMPLETE_OR_CONFLICTING_EVIDENCE'],automatic_repair_authorized=False)
 # Verify each existing record against original acquisition packet, not self-asserted identity alone.
 unique={};conflicts=set();bad=[];valid_count=0
 for entry in request['records']:
  try:
   p=load(root,entry['packet']);derived=acquire(root,p);r=load(root,entry['record'])
   require(r==derived,'record/lineage mismatch')
   id=r['correction_id']
   if id in unique and unique[id]!=r:conflicts.add(id)
   unique[id]=r;valid_count+=1
  except (ValueError,KeyError,TypeError,OSError):bad.append('INCOMPLETE_OR_CONFLICTING_EVIDENCE')
 invalid=set()
 for p in request['invalidations']:
  try:
   i=load(root,p);require(i['version']==V and i['verified'] is True and i['reason'] and i['record_id'] and i['evidence'],'invalidation incomplete')
   for a in i['evidence']:read_pin(root,a)
   invalid.add(i['record_id'])
  except (ValueError,KeyError,TypeError,OSError):bad.append('INCOMPLETE_OR_CONFLICTING_EVIDENCE')
 reasons=set(bad);matches=[];excluded=[]
 exact=[r for r in unique.values() if r['applicability']==conditions]
 # Conflicting distinct records for exactly one context may not be silently selected.
 if len({r['record_sha256'] for r in exact})>1:reasons.add('INCOMPLETE_OR_CONFLICTING_EVIDENCE')
 for id,r in sorted(unique.items()):
  a=r['applicability']
  if id in invalid:reasons.add('INVALIDATED');continue
  if id in conflicts:reasons.add('INCOMPLETE_OR_CONFLICTING_EVIDENCE');continue
  if r['lifecycle']!='VERIFIED':reasons.add('NOT_VERIFIED');continue
  local=[]
  for k,code in [('failure_signature_sha256','SIGNATURE_MISMATCH'),('environment','ENVIRONMENT_MISMATCH'),('preimage','PREIMAGE_MISMATCH'),('dependencies','DEPENDENCY_MISMATCH'),('operation','SIGNATURE_MISMATCH'),('declaration_sha256','DECLARATION_MISMATCH')]:
   if conditions[k]!=a[k]:reasons.add(code);local.append(code)
  if local:excluded.append(dict(correction_id=id,reasons=sorted(set(local))))
  if a==conditions:matches.append(dict(correction_id=id,record_sha256=r['record_sha256'],lifecycle=r['lifecycle'],recommendation=r['correction'],required_verification=r['required_verification'],contraindications=r['contraindications'],unresolved=r['unresolved'],automatic_repair_authorized=False))
 if 'INCOMPLETE_OR_CONFLICTING_EVIDENCE' in reasons:matches=[];status='ABSTAIN_INCOMPLETE_OR_CONFLICTING_EVIDENCE'
 elif matches:status='EXACT_VERIFIED_RECOMMENDATION'
 elif 'INVALIDATED' in reasons:status='ABSTAIN_INVALIDATED'
 else:status='NO_EXACT_APPLICABILITY'
 return dict(version=V,status=status,matches=matches,distinct_records=len(unique),duplicate_records=valid_count-len(unique),contraindications=[] if matches else sorted(reasons),excluded_near_matches=excluded,automatic_repair_authorized=False)
DETAIL_POLICY={'d04':('/operations','/findings','/relationships','/input_binding'),'receipt':('/actual/reasons','/actual/groups','/expected','/errors')}
def report_policy(root,p,report):
 if report.get('kind')=='D04-investigation-1.0':identify_report(root,p,'d04-report.json');return DETAIL_POLICY['d04']
 identify_report(root,p,'before/receipt.json');return DETAIL_POLICY['receipt']
def project(root,packet):
 require(packet['version']==V,'unsupported version')
 p=packet['report'];report=load(root,p);policy=report_policy(root,p,report)
 if report.get('kind')=='D04-investigation-1.0':
  fs=report['findings'];return dict(version=V,failure_description=report['status'],artifact_context=report['artifact_context'],locations=[dict(locator=f['locator'],required=f['required'],observed=f['observed'],violated_requirement=f['code'],certainty=f['certainty']) for f in fs],first_divergence=report['first_divergence'],relationships=report['relationships'],root_cause=report['root_cause'],correction_references=[],contraindications=['NO_EXACT_APPLICABLE_RECORD'],engineering_question='Establish the source of the observed divergence without assuming causation.',required_verification=report['minimum_verification'],unresolved=report['unresolved'],underlying_report=p,detail_fields=list(policy),automatic_repair_authorized=False)
 # Raw actual engineering receipt (not a synthetic diagnosis or transcript).
 r=report;sig=normalized(failure_sig(r));q=packet.get('retrieval')
 ret=dict(status='NO_EXACT_APPLICABILITY',matches=[],contraindications=['NO_EXACT_APPLICABLE_RECORD'])
 if q:
  request=load(root,q)
  if request.get('query',{}).get('failure_receipt')!=p:
   ret=dict(status='ABSTAIN_CONTEXT_MISMATCH',matches=[],contraindications=['PROJECTED_FAILURE_QUERY_CONTEXT_MISMATCH'])
  else:
   ret=retrieve(root,request)
 relationship='Observed failure, exact supervised change and verified postcondition bound by retrieved record; causal mechanism unknown.' if ret['matches'] else 'Observed failure only; no verified correction relationship established in this projection. Historical causation UNKNOWN.'
 return dict(version=V,failure_description=dict(required=sig['required_disposition'],observed=sig['observed_disposition']),locations=sig['unverified_checks'],violated_requirements=sig['reason_classes'],relationships=relationship,root_cause='UNKNOWN',correction_references=[dict(correction_id=x['correction_id'],record_sha256=x['record_sha256'],lifecycle=x['lifecycle']) for x in ret['matches']],contraindications=ret['matches'][0]['contraindications'] if ret['matches'] else ret['contraindications'],engineering_question='Does the exact historical supervised correction fit the present independently verified context?',required_verification=ret['matches'][0]['required_verification'] if ret['matches'] else ['Obtain complete current failure, identity and regression evidence'],unresolved=['No automatic repair authority or independent qualification'],underlying_report=p,detail_fields=list(policy),automatic_repair_authorized=False)
def detail(root,p):
 require(p['version']==V,'unsupported version')
 projection=load(root,p['projection']);ptr=p['pointer'];require(projection.get('version')==V,'unsupported projection version')
 x=load(root,projection['underlying_report']);allowed=report_policy(root,projection['underlying_report'],x)
 require(ptr in allowed and ptr in projection['detail_fields'],'target not allowed by authoritative disclosure policy')
 for k in ptr.split('/')[1:]:x=x[int(k)] if isinstance(x,list) else x[k.replace('~1','/').replace('~0','~')]
 return dict(version=V,pointer=ptr,source=projection['underlying_report'],value=x,value_sha256=sha(x),automatic_repair_authorized=False)
def main():
 a=argparse.ArgumentParser();a.add_argument('operation',choices=('acquire','retrieve','project','detail'));a.add_argument('--root',required=True);a.add_argument('--request',required=True);n=a.parse_args();root=Path(n.root)
 try:
  req=parse(Path(n.request).read_bytes());result={'acquire':acquire,'retrieve':retrieve,'project':project,'detail':detail}[n.operation](root,req)
 except (ValueError,KeyError,TypeError,OSError,IndexError) as exc:
  sys.stdout.buffer.write(CJ(dict(version=V,status='ABSTAIN_INVALID_OR_INCOMPLETE_EVIDENCE',reason=str(exc),automatic_repair_authorized=False))+b'\n');return 2
 sys.stdout.buffer.write(CJ(result)+b'\n');return 0
if __name__=='__main__':raise SystemExit(main())
