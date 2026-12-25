# SPDX-License-Identifier: MIT
"""One-shot cold reconstruction from exact public upstream archive bytes.
No caller-supplied private target; no raw source, logs, binary, or ScanCode contents exported.
"""
import concurrent.futures, os,sys,subprocess as sp,pathlib as p,json,hashlib,urllib.request,tarfile,zipfile,shutil,time,re,tomllib,collections,stat,tempfile
ROOT=p.Path.cwd()
OUT=ROOT/'uae-r3-evidence'; OUT.mkdir(exist_ok=True)
WORK=p.Path(tempfile.mkdtemp(prefix='uae-r3-',dir=os.environ.get('RUNNER_TEMP')))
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
def cold(archives,registry):
 start=time.monotonic()
 # Recreate source directories and checksums from the staged archives, without cargo vendor or registry retrieval.
 app=archives/'mise.tar.gz';req(hf(app)==SOURCE_SHA,'STAGED_SOURCE_CHANGE')
 with tarfile.open(app,'r:gz') as z: source_checks,ln=unpack(z,'mise-'+COMMIT,SRC,True)
 req(hf(SRC/'Cargo.lock')==LOCK,'COLD_LOCK_MISMATCH')
 VENDOR.mkdir();rows=[]
 for q in registry:
  k=q['name']+'-'+q['version'];f=archives/(k+'.crate');req(hf(f)==q['checksum'],'COLD_CRATE_CHECKSUM')
  vd=VENDOR/k
  with tarfile.open(f,'r:gz') as z: ch,ln0=unpack(z,k,vd)
  req(not ln0,'CRATE_SYMLINK')
  (vd/'.cargo-checksum.json').write_text(json.dumps({'files':ch,'package':q['checksum']},sort_keys=True),encoding='utf-8')
  # actual independently readback each extracted member against the archive-derived maps
  for n,h in ch.items(): req(hf(vd/n)==h,'COLD_MEMBER_MISMATCH')
  rows.append({'key':k,'crate_sha256':q['checksum'],'vendor_files':len(ch),'vendor_bytes':sum((vd/n).stat().st_size for n in ch)})
 req(len(rows)==1211,'COLD_VENDOR_COUNT')
 emit('cold-vendor-register',{'source_sha256':SOURCE_SHA,'lock_sha256':LOCK,'source_regular_files':len(source_checks),'source_symlinks':ln,'windows_symlinks_may_be_git_text':ISWIN,'registry_packages':len(rows),'vendor_regular_files':sum(x['vendor_files'] for x in rows),'vendor_bytes':sum(x['vendor_bytes'] for x in rows),'rows':sorted(rows,key=lambda x:x['key']),'seconds':round(time.monotonic()-start,2)})
 e=clean_env();e['CARGO_HOME']=str(OFFLINE);OFFLINE.mkdir()
 # Fresh Cargo home: no registry index or cache. Only local directory source.
 (OFFLINE/'config.toml').write_text('[source.crates-io]\nreplace-with = "retained-archive-directory"\n[source.retained-archive-directory]\ndirectory = '+json.dumps(str(VENDOR).replace('\\','/'))+'\n[net]\noffline = true\n',encoding='utf-8')
 e.update(CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(WORK/'target'),HTTP_PROXY='http://127.0.0.1:9',HTTPS_PROXY='http://127.0.0.1:9',ALL_PROXY='http://127.0.0.1:9',NO_PROXY='',CARGO_PROFILE_RELEASE_OPT_LEVEL='0',CARGO_PROFILE_RELEASE_LTO='false',CARGO_PROFILE_RELEASE_DEBUG='0',CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16',RUSTUP_TOOLCHAIN='1.100.1')
 if ISWIN:e['CARGO_PROFILE_RELEASE_PANIC']='unwind'
 prefix=[]
 if not ISWIN:
  probe=['sudo','-n','unshare','--net','--setuid',str(os.getuid()),'--setgid',str(os.getgid()),'--',sys.executable,'-c',"import os,socket;assert os.getuid()!=0 and len(socket.if_nameindex())==1"]
  pr=sp.run(probe,capture_output=True,timeout=20);req(pr.returncode==0,'NETWORK_NAMESPACE_UNAVAILABLE')
  prefix=probe[:probe.index(sys.executable)]+['/usr/bin/env','-i']+[k+'='+v for k,v in sorted(e.items())]
 STATUS['network_boundary']='Linux non-root network namespace + frozen Cargo' if prefix else 'Windows frozen Cargo directory source with empty registry, denied missing-crate test and proxy configuration; no OS network isolation claimed'
 args=['cargo','metadata','--frozen','--format-version','1','--filter-platform',TARGET,'--no-default-features','--features',FEATURES]
 # Negative control: remove exact required crate directory; no registry fallback.
 required=VENDOR/'anyhow-1.0.105';req(required.is_dir(),'NEGATIVE_FIXTURE_ABSENT')
 quarantine=WORK/'removed-crate';required.rename(quarantine)
 try:
  rc,_,err=run('cold_missing_crate',args,SRC,e,180,prefix)
  req(rc!=0 and rc is not None,'MISSING_CRATE_NOT_REFUSED')
 finally:quarantine.rename(required)
 rc,o,_=run('cold_metadata',args,SRC,e,180,prefix);req(rc==0,'COLD_METADATA_FAILED')
 d=json.loads(o.read_text(encoding='utf-8'));pkgs={x['id']:x for x in d['packages']}
 return e,prefix,pkgs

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
  e=clean_env()
  rc,o,_=run('rustc_current',['rustc','-vV'],WORK,e,60)
  if rc or b'release: 1.100.1' not in o.read_bytes():
   rc,_,_=run('rustup_provision',['rustup','toolchain','install','1.100.1','--profile','minimal','--target',TARGET],WORK,e,600);req(rc==0,'RUST_TOOLCHAIN_PROVISION_FAILED')
  e['RUSTUP_TOOLCHAIN']='1.100.1'
  rc,o,_=run('rustc_pinned',['rustc','-vV'],WORK,e,60);req(rc==0 and b'release: 1.100.1' in o.read_bytes() and b'20ddd01716a87c0fcf06ae4752d85a4abc15bcdf' in o.read_bytes(),'RUST_IDENTITY_MISMATCH')
  archives,registry=stage();STATUS['stage']='PASS'
  e,prefix,pkgs=cold(archives,registry);STATUS['cold_reconstruction']='PASS'
  build(e,prefix,pkgs);STATUS['maintenance']='PASS'
  # Frozen metadata/build must not create a registry package/index/cache tree.
  STATUS['registry_cache_absent']=not (OFFLINE/'registry').exists()
  req(STATUS['registry_cache_absent'],'REGISTRY_CACHE_PRESENT')
 except Exception as x:
  STATUS['fatal']=str(x) if isinstance(x,RuntimeError) and re.fullmatch(r'[A-Z_]+',str(x)) else type(x).__name__
 finally:emit('status',STATUS);print('bounded stages:',{k:v for k,v in STATUS.items() if k in ('stage','cold_reconstruction','maintenance','fatal','registry_cache_absent')},flush=True)
 return 0 if STATUS.get('maintenance')=='PASS' and STATUS.get('registry_cache_absent') else 1
if __name__=='__main__':sys.exit(main())
