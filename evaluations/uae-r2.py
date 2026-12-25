# SPDX-License-Identifier: MIT
"""One-shot public-upstream-only license/rebuild experiment.
No caller-supplied private target; no raw source, logs, binary, or ScanCode contents exported.
"""
import os,sys,subprocess as sp,pathlib as p,json,hashlib,urllib.request,tarfile,zipfile,shutil,time,re,tomllib,collections,stat,tempfile
ROOT=p.Path.cwd()
OUT=ROOT/'uae-r2-evidence'; OUT.mkdir(exist_ok=True)
WORK=p.Path(tempfile.mkdtemp(prefix='uae-r2-',dir=os.environ.get('RUNNER_TEMP')))
ISWIN=os.name=='nt'; PLAT='windows' if ISWIN else 'linux'; TARGET='x86_64-pc-windows-msvc' if ISWIN else 'x86_64-unknown-linux-gnu'
COMMIT='74b6b5fbcb361acb59705d3468a1f961f3444bac'
LOCK='533bf831f0b6fa917272372d34ddaaf380ccc063047704805b3891860db8e09d'
FEATURES='rustls-native-roots,self_update,vfox/vendored-lua'
SRC=WORK/'src'; ONLINE=WORK/'cargo-online'; OFFLINE=WORK/'cargo-offline'; VENDOR=WORK/'cargo-vendor'
LOG=WORK/'logs'; LOG.mkdir()
RECEIPTS=[]; STATUS={'platform':PLAT,'target':TARGET,'run':os.getenv('GITHUB_RUN_ID'),'sha':os.getenv('GITHUB_SHA'),'source_commit':COMMIT,'scan_requested':not ISWIN,'runner_os':os.getenv('RUNNER_OS'),'runner_arch':os.getenv('RUNNER_ARCH'),'image_os':os.getenv('ImageOS'),'image_version':os.getenv('ImageVersion')}
def emit(n,x):
 (OUT/(n+'.json')).write_text(json.dumps(x,sort_keys=True,indent=2)+'\n',encoding='utf-8')
def hf(path):
 with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def hb(b):return hashlib.sha256(b).hexdigest()
def req(ok,code):
 if not ok:raise RuntimeError(code)
def run(stage,args,cwd=WORK,env=None,timeout=900,prefix=()):
 start=time.monotonic();o=LOG/(stage+'.stdout');e=LOG/(stage+'.stderr')
 try:
  with o.open('wb') as so,e.open('wb') as se:
   r=sp.run([*map(str,prefix),*map(str,args)],cwd=cwd,env=env,stdout=so,stderr=se,timeout=timeout)
  rc=r.returncode;status='EXIT'
 except sp.TimeoutExpired:rc=None;status='TIMEOUT'
 except OSError:rc=None;status='START_FAILED'
 a={'stage':stage,'exit':rc,'status':status,'seconds':round(time.monotonic()-start,2),'stdout_sha256':hf(o) if o.is_file() else None,'stderr_sha256':hf(e) if e.is_file() else None,'stdout_bytes':o.stat().st_size if o.is_file() else 0,'stderr_bytes':e.stat().st_size if e.is_file() else 0}
 RECEIPTS.append(a);emit('receipts',RECEIPTS);print(stage,rc,status,flush=True)
 return rc,o,e
def clean_env():
 # No persisted checkout credential or workflow tokens, no upstream private input.
 return {k:v for k,v in os.environ.items() if not re.search(r'(?i)(TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH|API_KEY|ACTIONS_RUNTIME|GITHUB_|_PROXY)',k)}
def acquire(url,dest,size,digest):
 for retry in range(3):
  try:
   with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'pinned-public-evaluation'}),timeout=120) as r,dest.open('wb') as o:shutil.copyfileobj(r,o,1024*1024)
   req(dest.stat().st_size==size and hf(dest)==digest,'PUBLISHER_DIGEST_MISMATCH');return
  except Exception:
   dest.unlink(missing_ok=True)
   if retry==2:raise RuntimeError('PINNED_ACQUISITION_FAILED') from None
   time.sleep(2*(retry+1))
def binary_witness():
 suffix,expected_size,digest,member=('windows-x64.zip',96152361,'39e390853f64fa0deabe9bdb495efa5830912fc65fe64f98606804ad2e398635','mise/bin/mise.exe') if ISWIN else ('linux-x64.tar.xz',41724752,'225bf31aad27eaba7c04d9b4f70d3226f55ebfcd35f92f23e8ac4601c92e0ab2','mise/bin/mise')
 name='mise-v2026.12.13-'+suffix; file=WORK/name; acquire('https://github.com/jdx/mise/releases/download/v2026.12.13/'+name,file,expected_size,digest)
 # Binary is never executed here. Path witnesses are public crate name/version only.
 pat=re.compile(rb'(?:registry[/\\]src[/\\][A-Za-z0-9_.-]+[/\\])([A-Za-z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9_.-]+)?)[/\\]')
 def witness(f):
  found=set();h=hashlib.sha256();total=0;tail=b''
  while d:=f.read(8*1024*1024):
   h.update(d);total+=len(d);chunk=tail+d;found.update(m.group(1).decode() for m in pat.finditer(chunk));tail=chunk[-1024:]
  return {'path_witnesses':sorted(found),'binary_bytes':total,'binary_sha256':h.hexdigest(),'archive_sha256':digest,'archive_bytes':expected_size,'source':'static source path occurrence only; not an exact linked SBOM'}
 if ISWIN:
  with zipfile.ZipFile(file) as z,z.open(member) as f:r=witness(f)
 else:
  with tarfile.open(file,'r:xz') as z,z.extractfile(member) as f:r=witness(f)
 file.unlink();emit('publisher-witnesses',r);return r
def provision():
 e=clean_env();e['CARGO_HOME']=str(ONLINE);ONLINE.mkdir()
 SRC.mkdir()
 for stage,args in [
  ('git_init',['git','init','-q']),('git_config',['git','config','core.autocrlf','false']),('git_fetch',['git','fetch','--depth=1','--no-tags','https://github.com/jdx/mise.git',COMMIT]),('git_checkout',['git','checkout','--detach','FETCH_HEAD']),('git_commit',['git','rev-parse','HEAD'])]:
  rc,o,_=run(stage,args,SRC,e,600);req(rc==0,'SOURCE_CHECKOUT_FAILED')
 req(o.read_text().strip()==COMMIT and hf(SRC/'Cargo.lock')==LOCK,'SOURCE_LOCK_MISMATCH')
 # Prior independently executed 1.100.1 toolchain, no product-specific custom toolchain.
 rc,o,_=run('rustc_current',['rustc','-vV'],SRC,e,60)
 if rc or b'release: 1.100.1' not in o.read_bytes():
  rc,_,_=run('rustup_provision',['rustup','toolchain','install','1.100.1','--profile','minimal','--target',TARGET],SRC,e,600);req(rc==0,'RUST_TOOLCHAIN_PROVISION_FAILED')
  e['RUSTUP_TOOLCHAIN']='1.100.1'
 else:
  # Bind actual toolchain version rather than change the existing toolchain.
  e['RUSTUP_TOOLCHAIN']='stable'
 rc,o,_=run('rustc_pinned',['rustc','-vV'],SRC,e,60);req(rc==0 and b'release: 1.100.1' in o.read_bytes() and b'20ddd01716a87c0fcf06ae4752d85a4abc15bcdf' in o.read_bytes(),'RUST_IDENTITY_MISMATCH')
 STATUS['rustc']={'release':'1.100.1','commit':'20ddd01716a87c0fcf06ae4752d85a4abc15bcdf'}
 # Native cargo source vendor, original compressed registry packages independently checksum bound.
 rc,o,_=run('cargo_vendor',['cargo','vendor','--locked','--versioned-dirs',VENDOR],SRC,e,1200);req(rc==0,'CARGO_VENDOR_FAILED')
 config=o.read_text(encoding='utf-8');req('[source.' in config,'CARGO_VENDOR_CONFIG_MISSING')
 OFFLINE.mkdir();(OFFLINE/'config.toml').write_text(config,encoding='utf-8')
 e.update(CARGO_HOME=str(OFFLINE),CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(WORK/'target'),HTTP_PROXY='http://127.0.0.1:9',HTTPS_PROXY='http://127.0.0.1:9',ALL_PROXY='http://127.0.0.1:9',NO_PROXY='',CARGO_PROFILE_RELEASE_OPT_LEVEL='0',CARGO_PROFILE_RELEASE_LTO='false',CARGO_PROFILE_RELEASE_DEBUG='0',CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
 if ISWIN:e['CARGO_PROFILE_RELEASE_PANIC']='unwind'
 # Existing qualified Linux network namespace if available; Windows Cargo offline/proxy scope only.
 prefix=[]
 if not ISWIN and shutil.which('sudo') and shutil.which('unshare'):
  probe=['sudo','-n','unshare','--net','--setuid',str(os.getuid()),'--setgid',str(os.getgid()),'--',sys.executable,'-c',"import os,socket;assert os.getuid()!=0 and len(socket.if_nameindex())==1"]
  pr=sp.run(probe,capture_output=True,timeout=20)
  if pr.returncode==0:
   prefix=probe[:probe.index(sys.executable)]+['/usr/bin/env','-i']+[k+'='+v for k,v in sorted(e.items())]
 STATUS['network_boundary']='Linux non-root network namespace plus frozen Cargo' if prefix else 'Cargo frozen source-replacement and proxy configuration; no OS network denial claimed'
 rc,o,_=run('cargo_metadata',['cargo','metadata','--frozen','--format-version','1','--filter-platform',TARGET,'--no-default-features','--features',FEATURES],SRC,e,180,prefix);req(rc==0,'CARGO_METADATA_FAILED')
 d=json.loads(o.read_text(encoding='utf-8'));pkgs={x['id']:x for x in d['packages']};nodes={x['id']:x for x in d['resolve']['nodes']}
 key=lambda id:pkgs[id]['name']+'-'+pkgs[id]['version']
 roots=[x['id'] for x in d['packages'] if x['name'] in (('mise','mise-shim') if ISWIN else ('mise',)) and not x.get('source')]
 req(len(roots)==(2 if ISWIN else 1),'CARGO_ROOT_MISMATCH')
 roles=collections.defaultdict(set);queue=collections.deque((r,'runtime_candidate') for r in roots)
 while queue:
  ident,role=queue.popleft()
  if role in roles[ident]:continue
  roles[ident].add(role)
  for dep in nodes.get(ident,{}).get('deps',[]):
   for kind in dep.get('dep_kinds') or [{'kind':None}]:
    # Cargo metadata is target-filtered; dev edges never runtime.
    edge=kind.get('kind')
    next_role='dev_only_candidate' if edge=='dev' or role=='dev_only_candidate' else 'build_candidate' if edge=='build' or role=='build_candidate' else 'runtime_candidate'
    if any('proc-macro' in t['kind'] for t in pkgs[dep['pkg']]['targets']) and next_role=='runtime_candidate':next_role='build_candidate'
    queue.append((dep['pkg'],next_role))
 def lic(s): return s if isinstance(s,str) and len(s)<300 and re.fullmatch(r'[A-Za-z0-9 ._+()/:-]+',s) else None
 graph=[]
 for ident,pack in pkgs.items():
  k=key(ident);req(re.fullmatch(r'[A-Za-z0-9_.+-]+',k),'UNSAFE_CARGO_ID')
  graph.append({'key':k,'name':pack['name'],'version':pack['version'],'registry':bool(pack.get('source')),'roles':sorted(roles[ident]),'declared_license':lic(pack.get('license')),'proc_macro':any('proc-macro' in t['kind'] for t in pack['targets']),'dependencies':sorted(set(key(x['pkg']) for x in nodes.get(ident,{}).get('deps',[])))})
 emit('cargo-graph',{'target':TARGET,'features':FEATURES,'roots':[key(r) for r in roots],'scope':'Cargo target-filtered metadata, dev/build/runtime reachability candidates. Compiler observations separate; no exact linked SBOM claim.','rows':sorted(graph,key=lambda x:x['key'])})
 lock=tomllib.loads((SRC/'Cargo.lock').read_text())['package'];registry=[x for x in lock if x.get('source','').startswith('registry:')]
 cache={x.name:x for x in (ONLINE/'registry'/'cache').rglob('*.crate')};vrows=[]
 for x in registry:
  k=x['name']+'-'+x['version'];c=cache.get(k+'.crate');vd=VENDOR/k;ck=vd/'.cargo-checksum.json';req(c and ck.is_file(),'LOCKED_CRATE_MISSING')
  digest=hf(c);manifest=json.loads(ck.read_text(encoding='utf-8'));req(digest==x['checksum']==manifest['package'],'LOCKED_CRATE_CHECKSUM_MISMATCH')
  # Cargo-generated per-file bindings; compute actual payload digests for all accessible members.
  count=0;num=0;bad=0
  for fn,sh in manifest['files'].items():
   f=vd/fn
   if not f.is_file() or f.is_symlink():bad+=1;continue
   if hf(f)!=sh:bad+=1
   count+=1;num+=f.stat().st_size
  req(not bad,'VENDOR_MEMBER_MISMATCH')
  vrows.append({'key':k,'name':x['name'],'version':x['version'],'crate_bytes':c.stat().st_size,'crate_sha256':digest,'vendored_files':count,'vendored_bytes':num,'url':'https://static.crates.io/crates/'+x['name']+'/'+k+'.crate'})
 emit('vendor-register',{'lock_sha256':LOCK,'registry_packages':len(vrows),'crate_bytes':sum(x['crate_bytes'] for x in vrows),'vendored_bytes':sum(x['vendored_bytes'] for x in vrows),'vendored_files':sum(x['vendored_files'] for x in vrows),'rows':sorted(vrows,key=lambda x:x['key'])})
 return e,prefix,pkgs
LEGAL=re.compile(r'(?i)^(?:license|licence|copying|copyright|notice|unlicense|authors|attribution|third[-_ ]party(?:[-_ ]notices)?)(?:$|[_. -])')
MARKER=re.compile(rb'(?i)(copyright\b|SPDX-License-Identifier|permission is hereby granted|licensed under|license header|redistribution and use|\xc2\xa9)')
SECRET=re.compile(rb'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b|\b(?:xox[baprs]-[A-Za-z0-9-]{20,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{30,})\b')
ARCHIVE_EXT=('.zip','.tar','.tgz','.gz','.xz','.zst','.bz2','.7z','.jar','.whl','.crate','.rpm','.deb')
def scan_bulk():
 # Public upstream pinned Cargo vendor data only. Reuse qualified ScanCode acquisition/runtime
 # functions, not the private adapter CLI's synthetic-only public-CI gate. Raw scan never exported.
 sys.path.insert(0,str(ROOT/'evaluations/scancode-toolkit-v33/a01-r1'))
 import runtime
 ev={'platform':'linux','receipts':[]};scroot=WORK/'scancode';scroot.mkdir()
 release,env,prefix,vp,scan,_=runtime.setup(scroot,ev)
 # Redact setup receipt to known safe fields; never serialize raw input/outputs or host paths.
 emit('scancode-setup',{'platform':'linux','version':'33.0.0','network_boundary':ev.get('network_boundary'),'installed_wheels':ev.get('installed_wheels',[]),'receipts':ev['receipts'],'source':'Exact SC-EVAL A01-R1 runtime.setup, official upstream distribution, no adapter gate bypass'})
 corpus=WORK/'legal-corpus';corpus.mkdir()
 docs=collections.defaultdict(list);privacy=[];tot={'regular_files':0,'bytes':0,'header_projections':0,'named_legal_documents':0,'manifest_documents':0,'nested_or_opaque_candidates':0,'unsupported_object_count':0}
 def copy_document(k,fn,data,kind,src_sha,full_bytes):
  digest=hb(data);folder=corpus/digest;folder.mkdir(exist_ok=True);name='Cargo.toml' if kind=='manifest' else 'LICENSE.txt' if kind=='legal' else 'header.txt'
  dest=folder/name
  if not dest.exists():dest.write_bytes(data)
  # path hashes only (no unreviewed path disclosure), content digest allows private exact recovery.
  docs[(digest,name)].append({'crate':k,'member_path_sha256':hb(fn.encode()),'original_member_sha256':src_sha,'original_bytes':full_bytes,'scanned_bytes':len(data),'kind':kind})
 def inspect_tree(k,vd,tracked=None):
  for f in sorted(vd.rglob('*')):
   if tracked is not None and f.relative_to(vd).as_posix() not in tracked:continue
   if f.is_symlink():
    tot['unsupported_object_count']+=1;continue
   if not f.is_file():continue
   fn=f.relative_to(vd).as_posix()
   if fn=='.cargo-checksum.json':continue
   n=f.stat().st_size;tot['regular_files']+=1;tot['bytes']+=n
   header=b'';h=hashlib.sha256();matches=0;tail=b''
   with f.open('rb') as fp:
    while b:=fp.read(1024*1024):
     h.update(b)
     if not header:header=b[:16384]
     buf=tail+b;matches+=sum(m.end()>len(tail) for m in SECRET.finditer(buf));tail=buf[-1024:]
   sh=h.hexdigest()
   nested=fn.lower().endswith(ARCHIVE_EXT) or header[:4] in (b'PK\x03\x04',b'\x28\xb5\x2f\xfd')
   if nested:tot['nested_or_opaque_candidates']+=1
   if nested or matches:privacy.append({'crate':k,'member_path_sha256':hb(fn.encode()),'member_sha256':sh,'bytes':n,'token_pattern_matches':matches,'nested_or_opaque_candidate':nested})
   legal=bool(LEGAL.match(f.name))
   if legal and n<=16*1024*1024:
    copy_document(k,fn,f.read_bytes(),'legal',sh,n);tot['named_legal_documents']+=1
   elif f.name=='Cargo.toml' and n<=2*1024*1024:
    copy_document(k,fn,f.read_bytes(),'manifest',sh,n);tot['manifest_documents']+=1
   elif MARKER.search(header) and b'\x00' not in header:
    copy_document(k,fn,header,'header',sh,n);tot['header_projections']+=1
   elif legal:tot['unsupported_object_count']+=1
 for vd in sorted(VENDOR.iterdir()):
  if vd.is_dir():inspect_tree(vd.name,vd)
 # Upstream application legal/embedded source inventory, no dereferencing symlinks.
 k='mise-pinned-workspace';tracked=set(sp.check_output(['git','ls-files','-z'],cwd=SRC).decode('utf-8').split('\0'))
 inspect_tree(k,SRC,tracked)
 emit('source-privacy-coverage',dict(tot,matches=privacy,scope='Targeted raw credential classes + nested/opaque inventory; not semantic clearance. All matched content remains on ephemeral runner; no secret values emitted.'))
 emit('legal-corpus-index',{'scope':'Exact original named legal document bytes, original Cargo.toml, bounded original first 16 KiB text source headers containing license/copyright markers. Whole source files inventoried and hashed for credential patterns; source header projection is not full-source legal scan. Duplicate projected bytes scanned once by digest.','counts':tot,'unique_scan_inputs':len(docs),'mappings':[{'sha256':k[0],'file':k[1],'bindings':v} for k,v in sorted(docs.items())]})
 raw=WORK/'raw-scancode.json'
 # Native ScanCode official combined JSON profile, no SPDX/CycloneDX export.
 rc,_,_=run('scancode_bulk',[scan,'--info','--license','--copyright','--package','--processes','4','--strip-root','--json',raw,corpus],release,env,5400,prefix)
 req(raw.is_file(),'SCANCODE_RAW_REPORT_MISSING')
 data=json.loads(raw.read_text(encoding='utf-8')); rows=[];invalid=0
 def safe_expr(s):return s if isinstance(s,str) and len(s)<=500 and re.fullmatch(r'[A-Za-z0-9 ._+()/:-]+',s) else None
 for x in data.get('files',[]):
  if x.get('type')!='file':continue
  rel=x.get('path','').replace('\\','/').split('/')
  h=next((v for v in rel if re.fullmatch(r'[0-9a-f]{64}',v)),None)
  key=(h,rel[-1])
  if key not in docs:invalid+=1;continue
  # Detect license provenance, redact raw copyright/holder texts while retaining digests/count.
  c=x.get('copyrights') or [];holders=x.get('holders') or []
  expr=safe_expr(x.get('detected_license_expression_spdx') or x.get('detected_license_expression'))
  rows.append({'sha256':h,'file':rel[-1],'license_expression':expr,'copyright_count':len(c),'holder_count':len(holders),'copyright_records_sha256':hb(json.dumps(c,sort_keys=True).encode()),'holder_records_sha256':hb(json.dumps(holders,sort_keys=True).encode()),'scan_errors':len(x.get('scan_errors') or [])})
 actual={(r['sha256'],r['file']) for r in rows};missing=len(set(docs)-actual)
 emit('scancode-result',{'raw_report_sha256':hf(raw),'raw_report_bytes':raw.stat().st_size,'exit':rc,'scan_inputs':len(docs),'mapped_file_results':len(rows),'missing_results':missing,'unrecognized_paths':invalid,'scan_errors':sum(r['scan_errors'] for r in rows),'rows':sorted(rows,key=lambda x:(x['sha256'],x['file'])),'scope':'Redacted digest-bound ScanCode JSON license and copyright/holder classification, original raw not exported. Package/declared graph separately native Cargo. No privacy/legal final clearance.'})
 req(rc==0 and not missing and not invalid,'SCANCODE_BULK_INCOMPLETE')
def build(e,prefix,pkgs):
 cmd=['cargo','build','--release','--frozen','--target',TARGET,'-p','mise','--bin','mise','--message-format=json','--no-default-features','--features',FEATURES]
 rc,o,_=run('offline_rebuild',cmd,SRC,e,4800,prefix)
 artifacts=set()
 with o.open('rb') as f:
  for line in f:
   try:x=json.loads(line)
   except Exception:continue
   if x.get('reason')=='compiler-artifact':
    v=pkgs.get(x.get('package_id'))
    if v:artifacts.add(v['name']+'-'+v['version'])
 out=WORK/'target'/TARGET/'release'/('mise.exe' if ISWIN else 'mise')
 result={'exit':rc,'source_commit':COMMIT,'lock_sha256':hf(SRC/'Cargo.lock'),'features':FEATURES,'profile':'release unoptimized, LTO off; same functional feature set; no bit-identical reproduction','network_boundary':STATUS['network_boundary'],'compiler_observed_crates':sorted(artifacts),'binary':{'bytes':out.stat().st_size,'sha256':hf(out)} if rc==0 and out.is_file() else None,'runtime_execution':'NOT_RUN (maintenance witness, not repeated functional qualification)'}
 if ISWIN and rc==0:
  sc,_,_=run('offline_rebuild_shim',['cargo','build','--release','--frozen','--target',TARGET,'-p','mise-shim'],SRC,e,600,prefix);shim=out.parent/'mise-shim.exe';result['shim_exit']=sc;result['shim']={'bytes':shim.stat().st_size,'sha256':hf(shim)} if sc==0 and shim.is_file() else None
 emit('maintenance-build',result);req(rc==0 and out.is_file() and (not ISWIN or result.get('shim_exit')==0),'OFFLINE_BUILD_FAILED')
def main():
 req(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ARCH')=='X64','PUBLIC_NATIVE_RUNNER_REQUIRED')
 try:
  w=binary_witness(); STATUS['publisher_path_witness_count']=len(w['path_witnesses'])
  e,prefix,pkgs=provision();STATUS['provision']='PASS'
  # Independent stages, no premature stop due scanner timeout.
  if not ISWIN:
   try:scan_bulk();STATUS['bulk_scan']='PASS'
   except Exception as x:STATUS['bulk_scan']='HOLD';STATUS['scan_error']=str(x) if isinstance(x,RuntimeError) and re.fullmatch(r'[A-Z_]+',str(x)) else type(x).__name__
  try:build(e,prefix,pkgs);STATUS['maintenance']='PASS'
  except Exception as x:STATUS['maintenance']='HOLD';STATUS['build_error']=str(x) if isinstance(x,RuntimeError) and re.fullmatch(r'[A-Z_]+',str(x)) else type(x).__name__
 except Exception as x:STATUS['fatal']=str(x) if isinstance(x,RuntimeError) and re.fullmatch(r'[A-Z_]+',str(x)) else type(x).__name__
 finally:emit('status',STATUS);print('bounded stages:',{k:v for k,v in STATUS.items() if k in ('provision','bulk_scan','maintenance','fatal','scan_error','build_error')},flush=True)
 # Always return deciding bounded results; no raw logs, source or executable is retained as public artifact.
 return 0 if STATUS.get('provision')=='PASS' and STATUS.get('maintenance')=='PASS' and (ISWIN or STATUS.get('bulk_scan')=='PASS') else 1
if __name__=='__main__':sys.exit(main())
