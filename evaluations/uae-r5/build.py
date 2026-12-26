# SPDX-License-Identifier: MIT
"""One-shot cold reconstruction from exact public upstream archive bytes.
No caller-supplied private target; no raw source, logs, binary, or ScanCode contents exported.
"""
import concurrent.futures, os,sys,subprocess as sp,pathlib as p,json,hashlib,urllib.request,tarfile,zipfile,shutil,time,re,tomllib,collections,stat,tempfile
ROOT=p.Path.cwd()
OUT=ROOT/'r6-evidence'; OUT.mkdir(exist_ok=True)
WORK=p.Path(tempfile.mkdtemp(prefix='uae-r5-',dir=os.environ.get('RUNNER_TEMP')))
ISWIN=os.name=='nt'; PLAT='windows' if ISWIN else 'linux'; TARGET='x86_64-pc-windows-gnu' if ISWIN else 'x86_64-unknown-linux-gnu'
COMMIT='74b6b5fbcb361acb59705d3468a1f961f3444bac'
LOCK='533bf831f0b6fa917272372d34ddaaf380ccc063047704805b3891860db8e09d'
FEATURES='native-tls,vfox/vendored-lua'
SRC=WORK/'src'; ONLINE=WORK/'cargo-online'; OFFLINE=WORK/'cargo-offline'; VENDOR=WORK/'cargo-vendor'
LOG=WORK/'logs'; LOG.mkdir()
RECEIPTS=[]; STATUS={'platform':PLAT,'target':TARGET,'run':os.getenv('GITHUB_RUN_ID'),'sha':os.getenv('GITHUB_SHA'),'source_commit':COMMIT,'scan_requested':not ISWIN,'runner_os':os.getenv('RUNNER_OS'),'runner_arch':os.getenv('RUNNER_ARCH'),'image_os':os.getenv('ImageOS'),'image_version':os.getenv('ImageVersion')}
def emit(n,x):
 if n=='archive-stage':x={k:v for k,v in x.items() if k!='rows'}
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

SOURCE_BYTES=44332920
SOURCE_SHA='576e4743638baa4961cb994e9812d7b1213893b1ef3ac57ea55bb3fd6978a636'
SET_SHA='a69b2941359124687b7727cc365e1463de83099e0e364456a70bb391c4df4b8d'
def unpack(tf,root,dest,allow_links=False):
 dest.mkdir(parents=True,exist_ok=True); checks={}; links=[]
 for m in tf:
  if m.name==root: continue
  req(m.name.startswith(root+'/'),'ARCHIVE_ROOT')
  rn=m.name[len(root)+1:]; q=p.PurePosixPath(rn)
  req(not q.is_absolute() and '..' not in q.parts and '\\' not in rn and ':' not in rn and rn not in checks,'ARCHIVE_PATH')
  f=dest.joinpath(*q.parts); req(f.resolve().is_relative_to(dest.resolve()),'ARCHIVE_ESCAPE')
  if m.isdir(): f.mkdir(parents=True,exist_ok=True);continue
  f.parent.mkdir(parents=True,exist_ok=True)
  if m.issym() and allow_links:
   # Same tracked symlink representation as native Windows Git when symlinks disabled.
   target=(f.parent/m.linkname).resolve()
   req(not p.PurePosixPath(m.linkname).is_absolute() and target.is_relative_to(dest.resolve()),'SOURCE_LINK_ESCAPE')
   links.append((f,m.linkname));continue
  req(m.isfile(),'ARCHIVE_SPECIAL')
  b=tf.extractfile(m).read(); req(len(b)==m.size,'MEMBER_SIZE')
  with f.open('xb') as out:out.write(b)
  if not ISWIN:f.chmod(m.mode & 0o777)
  checks[rn]=hb(b)
 for f,t in links:
  if ISWIN:
   try:f.symlink_to(t,target_is_directory=(f.parent/t).is_dir())
   except OSError:f.write_text(t,encoding='utf-8',newline='')
  else:f.symlink_to(t)
 return checks,len(links)
def stage():
 # Initial provisioning only: reacquire exact independently retained public source artifact contents.
 # No private archive, Library ID, credentials, or raw source published or uploaded.
 start=time.monotonic(); archives=WORK/'archives';archives.mkdir()
 app=archives/'mise.tar.gz';acquire('https://codeload.github.com/jdx/mise/tar.gz/'+COMMIT,app,SOURCE_BYTES,SOURCE_SHA)
 with tarfile.open(app,'r:gz') as z:
  lock=z.extractfile('mise-'+COMMIT+'/Cargo.lock').read()
 req(hb(lock)==LOCK,'SOURCE_LOCK_MISMATCH')
 ps=tomllib.loads(lock.decode())['package'];registry=[x for x in ps if x.get('source','').startswith('registry+')]
 req(len(registry)==1211 and all(x['source']=='registry+https://github.com/rust-lang/crates.io-index' for x in registry),'REGISTRY_SET_MISMATCH')
 def fetch(x):
  k=x['name']+'-'+x['version'];f=archives/(k+'.crate')
  for t in range(3):
   try:
    with urllib.request.urlopen(urllib.request.Request('https://static.crates.io/crates/'+x['name']+'/'+f.name,headers={'User-Agent':'pinned-public-evaluation'}),timeout=120) as r,f.open('wb') as o:shutil.copyfileobj(r,o,1024*1024)
    req(hf(f)==x['checksum'],'CRATE_CHECKSUM');return {'key':k,'crate_bytes':f.stat().st_size,'crate_sha256':hf(f)}
   except Exception:
    f.unlink(missing_ok=True)
    if t==2:raise RuntimeError('CRATE_STAGE_FAILED') from None
    time.sleep(t+1)
 with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:rows=sorted(pool.map(fetch,registry),key=lambda x:x['key'])
 set_sha=hb(json.dumps(rows,sort_keys=True,separators=(',',':')).encode());req(set_sha==SET_SHA,'RETAINED_CONTENT_SET_MISMATCH')
 emit('archive-stage',{'source_bytes':SOURCE_BYTES,'source_sha256':hf(app),'lock_sha256':LOCK,'registry_packages':len(rows),'crate_bytes':sum(x['crate_bytes'] for x in rows),'set_sha256':set_sha,'rows':rows,'seconds':round(time.monotonic()-start,2),'scope':'Public upfront acquisition of exact retained constituent archive content, not private Library transfer. Cold phase reads only these digest verified equivalents.'})
 return archives,registry
from project import project,PINS
def derivative():
 archives,registry=stage()
 with tarfile.open(archives/'mise.tar.gz','r:gz') as z: source_checks,ln=unpack(z,'mise-'+COMMIT,SRC,True)
 req(hf(SRC/'Cargo.lock')==LOCK,'base lock')
 VENDOR.mkdir();patches=WORK/'patches';patches.mkdir();derivatives=[]
 for q in registry:
  k=q['name']+'-'+q['version'];f=archives/(k+'.crate');req(hf(f)==q['checksum'],'staged archive')
  if k in PINS:
   mod=WORK/(k+'-r4.tar.gz');r=project(k,f,mod)
   with tarfile.open(mod) as z:checks,links=unpack(z,k,patches/k)
   derivatives.append({'crate':k,'successor_sha256':r['successor']['sha256'],'changed_member_sha256':r['changed']['postimage']})
   continue
  vd=VENDOR/k
  with tarfile.open(f) as z:ch,links=unpack(z,k,vd)
  req(not links,'unexpected link')
  (vd/'.cargo-checksum.json').write_text(json.dumps({'files':ch,'package':q['checksum']},sort_keys=True))
  req(all(hf(vd/n)==h for n,h in ch.items()),'source readback')
 req(len(list(VENDOR.iterdir()))==1209 and len(derivatives)==2,'recipient source membership')
 pth=SRC/'Cargo.toml';with_patch=pth.read_text()+'\n[patch.crates-io]\n'
 for k in sorted(PINS):
  name=k.rsplit('-',1)[0];with_patch+=name+' = { path = '+json.dumps(str(patches/k))+' }\n'
 pth.write_text(with_patch)
 OFFLINE.mkdir();(OFFLINE/'config.toml').write_text('[source.crates-io]\nreplace-with = "retained-archive-directory"\n[source.retained-archive-directory]\ndirectory = '+json.dumps(str(VENDOR))+'\n[net]\noffline = true\n')

 # Exact R4 two source projections, relative patch paths are pinned by their content.
 e=clean_env()
 if ISWIN:
  from gnu import prepare
  native_bin, e=prepare(WORK,emit)
  cargo=str(native_bin/'cargo.exe'); rustc=str(native_bin/'rustc.exe')
  e.update(CC=str(native_bin/'gcc.exe'),CXX=str(native_bin/'g++.exe'),AR=str(native_bin/'ar.exe'),CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=str(native_bin/'gcc.exe'))
  e.pop('RUSTUP_TOOLCHAIN',None)
  # libz-ng-sys builds its vendored C source through CMake. Use only existing
  # explicitly discovered hosted runner build tools; never replace the pinned compiler.
  tools={}
  for name in ('cmake.exe','ninja.exe'):
   located=shutil.which(name)
   req(located is not None,'host CMake or Ninja unavailable')
   full=p.Path(located).resolve()
   rc,o,err=run('host-'+name,[str(full),'--version'],WORK,clean_env(),60)
   req(rc==0,'host CMake or Ninja version failed')
   tools[name]={'sha256':hf(full),'bytes':full.stat().st_size,'version':o.read_text(errors='replace').splitlines()[0]}
   e['PATH']+=';'+str(full.parent)
   if name=='cmake.exe':e['CMAKE']=str(full)
  e['CMAKE_GENERATOR']='Ninja'
  emit('host-build-prerequisites',tools)
 else:
  cargo='cargo';rustc='rustc';e['RUSTUP_TOOLCHAIN']='1.100.1'
 e.update(CARGO_HOME=str(OFFLINE),CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(WORK/'target'),HTTP_PROXY='http://127.0.0.1:9',HTTPS_PROXY='http://127.0.0.1:9',ALL_PROXY='http://127.0.0.1:9',NO_PROXY='',CARGO_PROFILE_RELEASE_OPT_LEVEL='s',CARGO_PROFILE_RELEASE_STRIP='symbols',CARGO_PROFILE_RELEASE_LTO='false',CARGO_PROFILE_RELEASE_DEBUG='0',CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',CARGO_PROFILE_RELEASE_PANIC='unwind')
 # Build-only runtime imports and toolchain exact observations. Linux compiler pin same prior qualified rustup toolchain.
 rc,o,err=run('rustc-pinned',[rustc,'-vV'],WORK,e,60)
 req(rc==0 and b'release: 1.100.1' in o.read_bytes() and b'20ddd01716a87c0fcf06ae4752d85a4abc15bcdf' in o.read_bytes(),'rust identity')
 emit('compiler',{'rustc':o.read_text(errors='replace'),'target':TARGET,'features':FEATURES,'native_toolchain':'GNU/UCRT retained package set' if ISWIN else 'same prior qualified Rust and Ubuntu host compiler'})
 prefix=[]
 if not ISWIN:
  probe=['sudo','-n','unshare','--net','--setuid',str(os.getuid()),'--setgid',str(os.getgid()),'--']
  req(sp.run(probe+[sys.executable,'-c',"import os,socket;assert os.getuid()!=0 and len(socket.if_nameindex())==1"],capture_output=True,timeout=20).returncode==0,'namespace unavailable')
  prefix=probe+['/usr/bin/env','-i']+[k+'='+v for k,v in sorted(e.items())]
 STATUS['network_boundary']='nonroot Linux net namespace + frozen directory source' if prefix else 'Windows frozen offline local directory source, proxy refusal, missing crate negative; not OS-wide isolation'
 original=tomllib.loads((SRC/'Cargo.lock').read_text())['package'];base={x['name']+'-'+x['version']:x for x in original}
 args=[cargo,'metadata','--format-version','1','--no-default-features','--features',FEATURES,'--filter-platform',TARGET,'--offline']
 rc,o,err=run('metadata-reconcile',args,SRC,e,180,prefix)
 if rc: print('metadata',re.findall(r'(?m)^error: ([^\n]{1,180})',err.read_text(errors='replace'))[:2],flush=True)
 req(rc==0,'metadata reconcile')
 successor=tomllib.loads((SRC/'Cargo.lock').read_text())['package'];post={x['name']+'-'+x['version']:x for x in successor}
 req(base.keys()==post.keys(),'lock version/membership changed')
 changed=[k for k in base if base[k]!=post[k]]
 req(set(changed)==set(PINS),'unexpected lock delta')
 req(all('source' not in post[k] and 'checksum' not in post[k] and base[k].get('dependencies')==post[k].get('dependencies') for k in PINS),'unexpected source substitution')
 emit('source-reconciliation',{'original_lock_sha256':LOCK,'derivative_lock_sha256':hf(SRC/'Cargo.lock'),'lock_packages':len(base),'changed_keys':changed,'derivatives':derivatives,'unmodified_source_count':1209,'selected_features':FEATURES})
 # negative control and actual frozen resolver
 args[-1]='--frozen'
 required=VENDOR/'anyhow-1.0.105';quarantine=WORK/'removed-crate';required.rename(quarantine)
 try:
  rc,_,_=run('missing-crate',args,SRC,e,180,prefix);req(rc not in (None,0),'missing crate not rejected')
 finally:quarantine.rename(required)
 rc,o,_=run('metadata-frozen',args,SRC,e,180,prefix);req(rc==0,'frozen metadata')
 meta=json.loads(o.read_text(encoding='utf-8')); pkgs={x['id']:x for x in meta['packages']}
 nodes=meta['resolve']['nodes'];emit('resolved-graph',{'target':TARGET,'features':FEATURES,'nodes':[{'key':pkgs[x['id']]['name']+'-'+pkgs[x['id']]['version'],'features':x['features'],'license':pkgs[x['id']].get('license'),'dependencies':[pkgs[y]['name']+'-'+pkgs[y]['version'] for y in x['dependencies'] if y in pkgs]} for x in nodes]})
 STATUS['source_stage']='PASS';emit('status',STATUS)
 linkmap=WORK/'r6-link.map'
 cmd=[cargo,'rustc','--release','--frozen','--target',TARGET,'-p','mise','--bin','mise','--message-format=json','--no-default-features','--features',FEATURES,'--','-C','link-arg=-Wl,-Map='+linkmap.as_posix()]
 # Actual compiler artifacts, not extrapolated from all possible dependency declarations.
 rc,o,err=run('offline-build',cmd,SRC,e,3900,prefix)
 compiled={}
 with o.open('rb') as f:
  for line in f:
   try:x=json.loads(line)
   except Exception:continue
   if x.get('reason')=='compiler-artifact':
    v=pkgs.get(x.get('package_id'))
    if v:
     k=v['name']+'-'+v['version']; compiled.setdefault(k,set()).update(x.get('target',{}).get('kind',[]))
 result={'exit':rc,'source_commit':COMMIT,'lock_sha256':hf(SRC/'Cargo.lock'),'features':FEATURES,'target':TARGET,'compiler_observed':[{'key':k,'kinds':sorted(v)} for k,v in sorted(compiled.items())],'network_boundary':STATUS['network_boundary'],'flags':'release opt-level=s; strip=symbols; no LTO, debug=0, codegen-units=16, panic=unwind; final GNU linker map'}
 if rc:
  errors=re.findall(r'(?m)^error(?::|\[E\d+\]:) ([^\n]{1,180})',err.read_text(errors='replace'))[:5]
  result['error_categories']=errors; result['bounded_error_indicators']={k:bool(re.search(v,err.read_text(errors='replace'),re.I)) for k,v in {'cmake_missing':'cmake.{0,100}(?:not found|not recognized|failed to execute|No such file)|(?:not find|not found).{0,100}cmake','ninja_missing':'ninja.{0,100}(?:not found|not recognized|No such file)|CMAKE_MAKE_PROGRAM is not set','compiler_failure':'C compiler.{0,100}(?:broken|not able|failed)|linker.{0,100}failed','path_missing':'os error 2|No such file or directory','command_failed':'command did not execute successfully','generator_failure':'could not create named generator|CMAKE_GENERATOR','native_dep_failure':'failed to find|could not find'}.items()};emit('build',result);raise RuntimeError('controlled build failed')
 exe=WORK/'target'/TARGET/'release'/('mise.exe' if ISWIN else 'mise');req(exe.is_file(),'no executable')
 result['binary']={'sha256':hf(exe),'bytes':exe.stat().st_size};emit('build',result)
 shim=None
 if ISWIN:
  sc,_,_=run('offline-shim',[cargo,'rustc','--release','--frozen','--target',TARGET,'-p','mise-shim','--','-C','link-arg=-Wl,-Map='+ (WORK/'r6-shim-link.map').as_posix()],SRC,e,900,prefix)
  shim=exe.parent/'mise-shim.exe';req(sc==0 and shim.is_file(),'shim failed');result['shim']={'sha256':hf(shim),'bytes':shim.stat().st_size}
  pe=sp.check_output([str(native_bin/'objdump.exe'),'-p',str(exe)],env=e,text=True,errors='replace')
  result['imports']=sorted(set(re.findall(r'DLL Name:\s*(\S+)',pe)))
  result['native_runtime_candidates']=[{'name':n,'sha256':hf(native_bin/n),'bytes':(native_bin/n).stat().st_size} for n in result['imports'] if (native_bin/n).is_file()]
 else:
  elf=sp.check_output(['readelf','-d',str(exe)],env=e,text=True)
  result['imports']=re.findall(r'Shared library: \[([^\]]+)\]',elf)
 # No source/bin exported. Scan binary for retained credential-shaped indicators without recording matched values.
 raw=exe.read_bytes()
 indicators={'private_key_header':len(re.findall(rb'-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----',raw)),
             'cloud_key_shape':len(re.findall(rb'AKIA[0-9A-Z]{16}',raw)),
             'github_token_shape':len(re.findall(rb'gh[pousr]_[A-Za-z0-9]{30,}',raw))}
 result['incremental_binary_pattern_counts']=indicators
 del raw
 emit('build',result);STATUS['build']='PASS';emit('status',STATUS)
 # Reuse exact A01 fixture and assertions on the actual new executable, no publisher download or acquired-tool execution.
 env=clean_env()
 if ISWIN:env['PATH']=e['PATH']
 env.update(MISE_SELF_UPDATE_AUTO='0',MISE_AUTO_INSTALL='0')
 rc,o,err=run('a01-acquisition',[sys.executable,str(p.Path(__file__).with_name('witness.py')),str(exe)],WORK,env,1200)
 out=[]
 for line in o.read_text(errors='replace').splitlines():
  if line.startswith(('UAE_RECEIPT ','UAE_COMMAND ','UAE_COMPLETE ')):
   tag,payload=line.split(' ',1)
   try:out.append({'record_type':tag,**json.loads(payload)})
   except Exception:pass
 emit('functional',{'exit':rc,'receipts':out,'scope':'actual new controlled mise binary, A01 original pinned assets and fixture; no acquired reference execution'})
 STATUS['functional']='PASS' if rc==0 else 'FAIL';emit('status',STATUS)
 req(rc==0,'acquisition witness failed')
 STATUS['registry_cache_absent']=not (OFFLINE/'registry').exists()
 # A solitary CACHEDIR.TAG is permissible under accepted R3, never a package cache.
 if not STATUS['registry_cache_absent']:
  present=[str(q.relative_to(OFFLINE/'registry')).replace('\\','/') for q in (OFFLINE/'registry').rglob('*') if q.is_file()]
  STATUS['registry_cache_files']=present;req(set(present)<= {'CACHEDIR.TAG'},'unexpected registry cache')
 from r6_export import export,shim_test
 if ISWIN:
  sh=shim_test(exe,shim,WORK,env);emit('shim-functional',sh);STATUS['shim_functional']='PASS' if sh['pass'] else 'FAIL'
 receipt=export(exe,shim,SRC,WORK,OUT,compiled,meta,linkmap,result,e);STATUS['private_export']='PASS';emit('status',STATUS)
 if ISWIN:req(sh['pass'],'native shim witness failed')
 STATUS['maintenance']='PASS';emit('status',STATUS)

def main():
 req(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ARCH')=='X64','native hosted runner only')
 try:
  if not ISWIN:
   rc,o,_=run('rustup-current',['rustc','+1.100.1','-vV'],WORK,clean_env(),60)
   if rc:
    rc,_,_=run('rustup-provision',['rustup','toolchain','install','1.100.1','--profile','minimal','--target',TARGET],WORK,clean_env(),600);req(rc==0,'rustup provision')
  derivative()
 except Exception as x:
  STATUS['fatal_type']=type(x).__name__
  STATUS['failure_site']=[{'function':f.name,'line':f.lineno,'module':p.Path(f.filename).name} for f in __import__('traceback').extract_tb(x.__traceback__) if p.Path(f.filename).name in ('build.py','gnu.py','project.py','r6_export.py')]
  STATUS['fatal_code']=str(x) if isinstance(x,RuntimeError) and re.fullmatch(r'[A-Za-z0-9_ -]{1,100}',str(x)) else 'bounded failure, see stage receipts'
 finally:
  emit('status',STATUS)
  print('R6_STATUS',json.dumps(STATUS,sort_keys=True),flush=True)
 # Do not export raw unaccepted binaries, source archives, or build logs.
 return 0 if STATUS.get('maintenance')=='PASS' else 1
if __name__=='__main__':sys.exit(main())
