#!/usr/bin/env python3
"""Oracle-free frozen challenge runner. No remediation or verdict adjudication."""
import base64,datetime as dt,hashlib,io,json,os,platform,shutil,stat,subprocess,sys,traceback,zipfile
from pathlib import Path
C='509085e5fd05a40e83ee136fbcfd011485839cd7'; T='cccd2a3af057cfe5d7e63f90d03ec53a99b53482'
CS='dbcd5e488478a2f8295b84c1312e57f3e5163d66aa134a205183ff6955318329'; KS='03f9914f12cad748c7c30ea9d488b1716821df25e7af3b1bfedc2692c1224600'
LIVE={'B02-05','B02-08'}
def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def h(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def pid(p):return h(p.read_bytes())
def rd(p):return json.loads(p.read_bytes())
def dump(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((json.dumps(x,sort_keys=True,indent=2)+'\n').encode())
def req(b,msg):
 if not b:raise ValueError(msg)
def pin(root,p):
 t=root/p['locator'];req(t.resolve().is_relative_to(root.resolve()) and t.is_file() and not t.is_symlink(),'pin path '+p['locator']);req(pid(t)=={k:p[k] for k in ('bytes','sha256')},'pin identity '+p['locator']);return t
def inventory(root):
 out=[]
 for q in sorted(root.rglob('*'),key=lambda x:x.relative_to(root).as_posix()):
  st=q.lstat();attrs=getattr(st,'st_file_attributes',0)
  kind='LINK' if q.is_symlink() or attrs&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0) else 'DIR' if q.is_dir() else 'FILE' if q.is_file() else 'OTHER'
  out.append(dict(path=q.relative_to(root).as_posix(),kind=kind,bytes=st.st_size if kind=='FILE' else None,sha256=pid(q)['sha256'] if kind=='FILE' else None))
 return out
def files(root):
 return {x['path']:{k:x[k] for k in ('bytes','sha256')} for x in inventory(root) if x['kind']=='FILE'}
def physical(root,st,dirs):
 inv=inventory(root);req(all(i['kind'] in ('DIR','FILE') for i in inv),'unsupported file kind')
 req({i['path']:{k:i[k] for k in ('bytes','sha256')} for i in inv if i['kind']=='FILE'}==st['final_manifest'],'complete 1549-file manifest mismatch')
 req([i['path'] for i in inv if i['kind']=='DIR']==dirs,'directory inventory mismatch')
 return inv
def zip_extract(z,root,manifest):
 with zipfile.ZipFile(z) as a:
  req(len(a.namelist())==len(set(a.namelist())) and set(a.namelist())==set(manifest),'archive membership')
  for n,v in manifest.items():
   b=a.read(n);req(h(b)==v,'archive member '+n);p=root/n;req(p.resolve().is_relative_to(root.resolve()) and not p.exists(),'overlap '+n);p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
def runtime(host):
 actual={'host':host,'os':platform.platform(),'machine':platform.machine(),'python':platform.python_version(),'executable':sys.executable,'run_id':os.environ.get('GITHUB_RUN_ID'),'job':os.environ.get('GITHUB_JOB'),'runner_os':os.environ.get('RUNNER_OS'),'image_os':os.environ.get('ImageOS'),'image_version':os.environ.get('ImageVersion'),'actual_utc':now()}
 req(sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('x86_64','amd64') and actual['run_id'],'native runtime identity')
 if host=='windows-2022':req(os.name=='nt' and platform.version().split('.')[-1]=='20348','not Windows Server 2022')
 else:
  req(os.name=='posix' and platform.system()=='Linux' and platform.freedesktop_os_release().get('VERSION_ID')=='24.04','not Ubuntu 24.04')
 return actual
def cand(source,contract):
 req(pid(source)['sha256']==CS and pid(contract)['sha256']==KS,'frozen candidate/contract mismatch')
 return {'candidate_commit':C,'tree':T,'source':pid(source),'contract':pid(contract)}
def timestamp(v):
 return dt.datetime.fromisoformat(v.replace('Z','+00:00'))
def fresh(rec):
 ts=[]
 def walk(o):
  if isinstance(o,dict):
   for k,v in o.items():
    if isinstance(v,str) and k in ('actual_utc','started_utc','ended_utc','observed_utc'):
     req(timestamp(v)<=dt.datetime.now(dt.timezone.utc),'future actual observation');ts.append((k,v))
    elif isinstance(v,str) and k in ('actual_valid_until','actual_expires_at','expires_at'):
     req(timestamp(v)>=dt.datetime.now(dt.timezone.utc),'expired actual evidence')
    else:walk(v)
  elif isinstance(o,list):
   for x in o:walk(x)
 walk(rec)
 return ts
def preflight(root,row,pins,host):
 case=row['case_id'];checks={}
 for p in [row['final_declaration'],row['final_observations'],*row['plans'],*row['supplementary_binding_records'],*[x['pin'] for x in row['genuine_attestations']],*[x['pin'] for x in pins]]:pin(root,p)
 checks['all_pins']={'direct':len(pins),'attestations':len(row['genuine_attestations']),'plans':len(row['plans']),'bindings':len(row['supplementary_binding_records'])}
 checked=[]
 for x in row['genuine_attestations']:
  a=rd(pin(root,x['pin']));req(a['case_id']==case and a['platform']==row['platform'] and a['review_id']==x['review_id'] and a['independent_reviewer_verified'] is True,'attestation identity/authority')
  if 'candidate_sha256' in a:req(a['candidate_sha256']==CS,'attestation candidate')
  if 'plan_sha256' in a:req(a['plan_sha256'] in [p['sha256'] for p in row['plans']],'attestation plan')
  checked.append({'kind':x['kind'],'pin':x['pin'],'freshness_fields':fresh(a)})
 checks['attestation_checks']=checked
 n=[]
 for v in row['actual_native_evidence']:
  n.extend(fresh(v));req(v['native_run_id'] in ('52204008384','52208018694'),'unrecognized prior run')
  if 'actual_receipt' in v: p=pin(root,v['actual_receipt']);req(rd(p)==v['receipt'],'native receipt byte binding')
  elif 'locator'in v and v.get('kind')=='native_survivor_readback':
   # actual-current evidence file bound in the G5 overlay; raw native record pin verified in accepted parent.
   loc=next((root/a['locator'] for a in row['supplementary_binding_records'] if a['locator'].endswith('binding-receipt.json')),None)
   req(loc is not None,'missing successor receipt')
   current=root/case/'bound/actual-current-readback-evidence.dat'
   if case in ('B02-S12','B02-S18'):
    req(pid(current)==v['identity'] and rd(current)==v['receipt'],'current survivor historical native evidence')
    actual=pid(root/v['receipt']['current_observation']['location'])
    req(actual==v['receipt']['current'],'current survivor changed')
    req(pid(root/case/'bound/actual-authorization-evidence.dat')==v['receipt']['authority'],'authorization evidence changed')
    checks['actual_survivor_readback']={'current':actual,'original':v['receipt']['original'],'actual_utc':now(),'identity_equal':actual==v['receipt']['original']}
 checks['native_preparation_timestamps']=fresh(row['native_preparation'])
 checks['actual_source_timestamps']=n
 checks['actual_freshness_basis']='Current exact immutable synthetic records and physical readbacks; no separately declared real-time expiry in accepted evidence; scenario timestamps preserved unchanged. No actual disposal authorization.'
 checks['scenario_expiry']=row['scenario_expiry']
 if case=='B02-S17':
  o=rd(root/row['final_observations']['locator']);req(any(x['kind']=='RECOVERY' and x['status']=='UNKNOWN' for x in o['checks']),'S17 unknown changed')
 return checks
def invoke(source,decl,obs,cwd,out,checks,preserve,rt,ident,row):
 before=preserve();dump(out/'before.json',before)
 dump(out/'preflight.json',{'case_id':row['case_id'],'row':row,'runtime':rt,'candidate':ident,'checks':checks,'immediate_utc':now(),'inputs':{'declaration':pid(decl),'observations':pid(obs)}})
 req(not (out/'process.json').exists(),'refuse rerun')
 cmd=[sys.executable,'-I','-B',str(source),'--declaration',str(decl),'--observations',str(obs)];start=now()
 ret={'command':cmd,'cwd':str(cwd),'start_utc':start,'case_id':row['case_id'],'host':row['host']}
 try:
  r=subprocess.run(cmd,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
  ret.update(exit_code=r.returncode,stdout=h(r.stdout),stderr=h(r.stderr),execution='EXECUTED')
  (out/'stdout.bin').write_bytes(r.stdout);(out/'stderr.bin').write_bytes(r.stderr)
 except subprocess.TimeoutExpired as e:
  (out/'stdout.bin').write_bytes(e.stdout or b'');(out/'stderr.bin').write_bytes(e.stderr or b'');ret.update(execution='INTERRUPTED_TIMEOUT',exit_code=None)
 finally:
  ret['end_utc']=now();dump(out/'process.json',ret)
 after=preserve();dump(out/'after.json',after)
 ret['preserved']=after==before;ret['candidate_after']=pid(source);dump(out/'process.json',ret)
 req(ret['preserved'] and pid(source)==ident['source'],'read-only preservation failure')
def scope_sole(root,plan,host):
 inv=inventory(root);req(all(x['kind'] in ('FILE','DIR') for x in inv),'links in live root')
 req(files(root)==plan['expected_payloads'],'scoped live inventory mismatch')
 dirs=set()
 for n in plan['expected_payloads']:
  for p in Path(n).parents:
   if str(p)!='.':dirs.add(p.as_posix())
 req({x['path'] for x in inv if x['kind']=='DIR'}==dirs,'live directories mismatch')
 req(inventory(root/plan['candidate_locator'])==plan['expected_candidate_inventory'],'live candidate mismatch')
 receiver=inventory(root/plan['control_receiver_locator'])
 # canonical digest identical to accepted H() function
 digest=hashlib.sha256(json.dumps(receiver,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
 req(digest==plan['control_custody_readback_group_sha256'],'receiver identity')
 target=plan['expected_target'];occ=[]
 for n,v in files(root).items():
  if v==target:occ.append(n)
  if zipfile.is_zipfile(root/n):
   with zipfile.ZipFile(root/n) as z:
    for member in z.namelist():
     b=z.read(member);req(not zipfile.is_zipfile(io.BytesIO(b)),'nested archive')
     if h(b)==target:occ.append(n+'!'+member)
 req(occ==[plan['expected_single_location']],'sole target mismatch')
 hidden=None;delivery=None
 if plan['case_id']=='B02-05':
  p=root/plan['expected_single_location'];hidden={'dot_name':p.name.startswith('.'),'native_windows_hidden':bool(p.stat().st_file_attributes&stat.FILE_ATTRIBUTE_HIDDEN) if os.name=='nt' else None}
  req(hidden['dot_name'] and (os.name!='nt' or hidden['native_windows_hidden']),'missing hidden attribute')
 else:
  actual=pid(root/'B02-08/current-recipient/target.txt');req(actual!=target,'delivery contradiction not preserved');delivery={'actual':actual,'required':target}
 return {'inventory':inv,'receiver':receiver,'occurrence':occ,'hidden':hidden,'delivery':delivery,'actual_utc':now(),'isolation':'enumerated live transfer workspace; historical payloads and original transfer archive absent; no OS/network isolation claim'}
def main(host,work,out,srcdir):
 rt=runtime(host);source=srcdir/'alm/reconcile.py';contract=srcdir/'alm/Contract.json';ident=cand(source,contract)
 def git(*args):return subprocess.check_output(['git','-C',str(srcdir),*args],text=True).strip()
 req(git('rev-parse','HEAD^')==C and git('rev-parse',C+'^{tree}')==T,'candidate ancestry/tree')
 req(git('diff','--name-only',C,'HEAD','--','alm')=='','candidate source tree changed')
 ident['execution_commit']=git('rev-parse','HEAD');ident['execution_tree']=git('rev-parse','HEAD^{tree}')
 data=work/'data';data.mkdir(parents=True,exist_ok=False)
 b64=b''.join(p.read_bytes().strip() for p in sorted((srcdir/'g7').glob(host+'-*.b64')));packed=base64.b64decode(b64,validate=True)
 expected=rd(srcdir/'g7/input-register.json')[host];req(h(packed)==expected,'transfer bundle identity')
 with zipfile.ZipFile(io.BytesIO(packed)) as z:z.extractall(data)
 st=rd(data/'state.json');original=rd(data/'original.json');r2=rd(data/'r2.json');g5=rd(data/'g5.json')
 req(pid(data/'snapshot.zip')==st['original_snapshot'],'snapshot identity')
 req(len(original)==1370 and len(r2)==56 and len(g5)==123,'restoration counts')
 root=work/'restored';root.mkdir()
 for n,m in [('snapshot.zip',original),('r2.zip',r2),('g5.zip',g5)]:zip_extract(data/n,root,m)
 for row in rd(data/'empty.json'):
  p=root/row['relative_path'];p.mkdir(exist_ok=False);req(not list(p.iterdir()),'empty directory')
 directories=rd(data/'dirs.json');inv=physical(root,st,directories);dump(out/'restore.json',{'runtime':rt,'candidate':ident,'input_bundle':expected,'file_count':1549,'directory_count':len(directories),'input_counts':[1370,56,123],'inventory':inv,'empty':rd(data/'empty.json')})
 pins=rd(data/'pins.json');roster=rd(data/'roster.json')
 for row in roster:
  case=row['case_id'];caseout=out/case;caseout.mkdir(parents=True)
  try:
   # Complete frozen scope readback immediately before the case, including all actual evidence files.
   full=physical(root,st,directories);checks=preflight(root,row,[x for x in pins if x['case_id']==case],host)
   cand(source,contract);req(inventory(root/row['physical_candidate_root'])==row['physical_candidate_inventory'],'case physical inventory')
   if case in LIVE:
    # Stage only exact current operational bytes and non-payload evidence controls for fresh workers.
    transfer=work/('transfer-'+case);control=transfer/'control';live=transfer/'live';control.mkdir(parents=True);live.mkdir()
    plan=rd(pin(root,row['plans'][0]));raw=pin(root,plan['transfer']);zip_extract(raw,live,plan['expected_payloads'])
    req(files(live)==plan['expected_payloads'],'staged live scope mismatch')
    binding=rd(pin(root,row['supplementary_binding_records'][0]));isolation_pin=binding['actual_isolation_evidence']
    for p in [row['final_declaration'],row['final_observations'],*row['plans'],*row['supplementary_binding_records'],*[x['pin'] for x in row['genuine_attestations']],*[x['pin'] for x in pins if x['case_id']==case],row['actual_native_evidence'][0]['actual_receipt'],isolation_pin]:
     f=pin(root,p);dest=control/'refs'/p['locator'];dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(f.read_bytes())
    # No copy of the original transfer, prior fixture root or historical materialized payloads.
    shutil.copyfile(source,control/'reconcile.py');shutil.copyfile(contract,control/'Contract.json');shutil.copyfile(Path(__file__),control/'runner.py')
    dump(control/'request.json',{'row':row,'pins':[x for x in pins if x['case_id']==case],'parent_preflight':checks,'parent_restore':pid(out/'restore.json'),'candidate':ident,'runtime':rt})
    dump(control/'manifest.json',files(control));dump(caseout/'staged.json',{'status':'STAGED_FRESH_WORKER_REQUIRED','manifest':pid(control/'manifest.json'),'scope':files(live),'full_restoration_verified':True,'preflight':checks})
    continue
   # Full read-only before and after inventories; output lives outside restored tree.
   invoke(source,root/row['final_declaration']['locator'],root/row['final_observations']['locator'],root/row['physical_candidate_root'],caseout,checks,lambda:physical(root,st,directories),rt,ident,row)
  except Exception as e:dump(caseout/'failure.json',{'case_id':case,'host':host,'error':repr(e),'traceback':traceback.format_exc(),'actual_utc':now(),'invocation_record_present':(caseout/'process.json').exists()})
 dump(out/'end-state.json',physical(root,st,directories));dump(out/'resource.json',{'host':host,'run':rt['run_id'],'candidates':33,'native_role':'restoration and challenge/transfer staging'})
def live(host,transfer,out):
 control=transfer/'control';root=transfer/'live';req(files(control)=={**rd(control/'manifest.json'),'manifest.json':pid(control/'manifest.json')},'control manifest')
 q=rd(control/'request.json');row=q['row'];case=row['case_id'];req(case in LIVE and row['host']==host,'live case identity')
 rt=runtime(host);source=control/'reconcile.py';contract=control/'Contract.json';ident=cand(source,contract);req(all(q['candidate'][k]==ident[k] for k in ident),'staging candidate identity')
 refs=control/'refs';plan=rd(pin(refs,row['plans'][0]))
 # GitHub artifact materializes only transfer metadata + approved operational payloads. Restore native hidden attribute from exact accepted plan.
 if os.name=='nt' and case=='B02-05':
  import ctypes
  p=root/plan['expected_single_location'];req(ctypes.windll.kernel32.SetFileAttributesW(str(p),p.stat().st_file_attributes|stat.FILE_ATTRIBUTE_HIDDEN)!=0,'could not set hidden')
 checks=preflight(refs,row,q['pins'],host);checks['fresh_live_scope']=scope_sole(root,plan,host)
 binding=rd(pin(refs,row['supplementary_binding_records'][0]));pin(refs,binding['actual_isolation_evidence']);checks['actual_scoped_isolation_pin']=binding['actual_isolation_evidence'];
 checks['parent_native_restoration']=q['parent_restore'];checks['control_scope_files']=files(control)
 # confirm operational scope is exact and no target payload duplicated in control, including nested archives
 for p in control.rglob('*'):
  if p.is_file():req(pid(p)!=plan['expected_target'] and not zipfile.is_zipfile(p),'unexpected historical payload or transport in control')
 def preserve():return {'control':inventory(control),'live':inventory(root),'hidden':(root/plan['expected_single_location']).stat().st_file_attributes if os.name=='nt' and case=='B02-05' else None}
 invoke(source,refs/row['final_declaration']['locator'],refs/row['final_observations']['locator'],root/plan['candidate_locator'],out,checks,preserve,rt,{**ident,'staging_tree':q['candidate']['execution_tree'],'staging_commit':q['candidate']['execution_commit']},row)
if __name__=='__main__':
 mode,host,work,out,*rest=sys.argv[1:];out=Path(out).resolve();out.mkdir(parents=True,exist_ok=True)
 try:
  if mode=='main':main(host,Path(work).resolve(),out,Path(rest[0]).resolve())
  else:live(host,Path(work).resolve(),out)
 except BaseException as e:
  dump(out/'fatal.json',{'error':repr(e),'traceback':traceback.format_exc(),'host':host,'utc':now()});raise
