# SPDX-License-Identifier: MIT
"""One-shot cold reconstruction from exact public upstream archive bytes.
No caller-supplied private target; no raw source, logs, binary, or ScanCode contents exported.
"""
import concurrent.futures, os,sys,subprocess as sp,pathlib as p,json,hashlib,urllib.request,tarfile,zipfile,shutil,time,re,tomllib,collections,stat,tempfile
ROOT=p.Path.cwd()
OUT=ROOT/'r4-recipient-evidence'; OUT.mkdir(exist_ok=True)
WORK=p.Path(tempfile.mkdtemp(prefix='uae-r3-',dir=os.environ.get('RUNNER_TEMP')))
ISWIN=os.name=='nt'; PLAT='windows' if ISWIN else 'linux'; TARGET='x86_64-pc-windows-msvc' if ISWIN else 'x86_64-unknown-linux-gnu'
COMMIT='74b6b5fbcb361acb59705d3468a1f961f3444bac'
LOCK='533bf831f0b6fa917272372d34ddaaf380ccc063047704805b3891860db8e09d'
FEATURES='rustls-native-roots,self_update,vfox/vendored-lua'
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
 e=clean_env();e.update(CARGO_HOME=str(OFFLINE),CARGO_NET_OFFLINE='true',RUSTUP_TOOLCHAIN='1.100.1',HTTP_PROXY='http://127.0.0.1:9',HTTPS_PROXY='http://127.0.0.1:9',ALL_PROXY='http://127.0.0.1:9')
 probe=['sudo','-n','unshare','--net','--setuid',str(os.getuid()),'--setgid',str(os.getgid()),'--']
 req(sp.run(probe+[sys.executable,'-c',"import os,socket;assert os.getuid()!=0 and len(socket.if_nameindex())==1"],capture_output=True,timeout=20).returncode==0,'actual network namespace unavailable')
 prefix=probe+['/usr/bin/env','-i']+[k+'='+v for k,v in sorted(e.items())]
 original=tomllib.loads((SRC/'Cargo.lock').read_text())['package'];base={x['name']+'-'+x['version']:x for x in original};res=[]
 for i,target in enumerate(['x86_64-unknown-linux-gnu','x86_64-pc-windows-msvc','x86_64-pc-windows-gnu']):
  args=['cargo','metadata','--format-version','1','--no-default-features','--features',FEATURES,'--filter-platform',target,'--offline' if i==0 else '--frozen']
  rc,o,err=run('recipient-metadata-'+str(i),args,SRC,e,timeout=90,prefix=prefix)
  if rc != 0:
   err_text=err.read_text(errors='replace');print('metadata_error_categories',re.findall(r'(?m)^error: ([^\n]{1,200})',err_text)[:2],flush=True)
  req(rc==0,'recipient patch metadata failed')
  data=json.loads(o.read_text());pkgs=data['packages'];resolved={a['id'] for a in data['resolve']['nodes']}
  res.append({'target':target,'resolved':[{'key':a['name']+'-'+a['version'],'source_kind':'path' if a['source'] is None else 'registry','declared_license':a.get('license')} for a in pkgs if a['id'] in resolved],'package_count':len(pkgs)})
 successor=tomllib.loads((SRC/'Cargo.lock').read_text())['package'];post={x['name']+'-'+x['version']:x for x in successor}
 req(base.keys()==post.keys(),'lock version/membership changed')
 changed=[k for k in base if base[k]!=post[k]]
 req(set(changed)==set(PINS),'unexpected derivative lock changes')
 req(all('source' not in post[k] and 'checksum' not in post[k] and base[k].get('dependencies')==post[k].get('dependencies') for k in PINS),'unexpected source substitution')
 emit('recipient-reconciliation',{'original_lock_sha256':LOCK,'derivative_lock_sha256':hf(SRC/'Cargo.lock'),'lock_packages':len(base),'changed_keys':changed,'unchanged_lock_packages':len(base)-len(changed),'derivatives':derivatives,'unmodified_source_count':1209,'targets':res,'network_boundary':'Nonroot unshare --net with only loopback, Cargo offline/frozen metadata. No product build. Public upfront exact source equivalence only; private archives not transferred.'})
 print('RECIPIENT_METADATA_PASS',flush=True)
if __name__=='__main__':
 try:derivative()
 finally:shutil.rmtree(WORK,ignore_errors=True)
