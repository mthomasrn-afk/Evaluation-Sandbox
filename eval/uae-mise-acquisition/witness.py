"""Acquisition-only native qualification. Never execute the acquired tools."""
import hashlib, json, os, pathlib, shutil, subprocess, sys, tarfile, tempfile, urllib.request, zipfile
import tomllib
P=pathlib.Path
WINDOWS=os.name=="nt"
PLATFORM="windows-x64" if WINDOWS else "linux-x64"
ASSET=("mise-v2026.12.13-windows-x64.zip",96152361,"39e390853f64fa0deabe9bdb495efa5830912fc65fe64f98606804ad2e398635","b6f7dfd9fc4d30b4d8243baba3aa4efd54a7bb2baa168bf798ed59a754de1de1") if WINDOWS else ("mise-v2026.12.13-linux-x64.tar.xz",41724752,"225bf31aad27eaba7c04d9b4f70d3226f55ebfcd35f92f23e8ac4601c92e0ab2","5f60bd854e7d8c8d48554dd4e15e10d62225755413b1e8fd3a08eebff482acdf")
CONFIG=P(__file__).with_name("mise.toml").read_text()
pin=tomllib.loads(CONFIG)["tools"]["http:reference"]["platforms"][PLATFORM]
def sha(p):
 with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def hx(b):return hashlib.sha256(b).hexdigest()
def req(ok,label,**data):
 print("UAE_RECEIPT "+json.dumps({"check":label,"pass":bool(ok),**data},sort_keys=True),flush=True)
 if not ok:raise RuntimeError(label)
with tempfile.TemporaryDirectory(prefix="acquisition witness ") as tmp:
 root=P(tmp)
 archive=root/ASSET[0]
 urllib.request.urlretrieve("https://github.com/jdx/mise/releases/download/v2026.12.13/"+ASSET[0],archive)
 req(archive.stat().st_size==ASSET[1] and sha(archive)==ASSET[2],"mise archive identity",sha256=sha(archive),bytes=archive.stat().st_size)
 member="mise/bin/mise.exe" if WINDOWS else "mise/bin/mise"
 exe=root/("mise.exe" if WINDOWS else "mise")
 with (zipfile.ZipFile(archive) if WINDOWS else tarfile.open(archive)) as z:
  with (z.open(member) if WINDOWS else z.extractfile(member)) as f, exe.open("wb") as out:shutil.copyfileobj(f,out)
 exe.chmod(0o755)
 req(sha(exe)==ASSET[3],"mise executable identity",sha256=sha(exe))
 base={k:v for k,v in os.environ.items() if not k.startswith("MISE_")}
 base.update(MISE_CONFIG_DIR=str(root/"config"),MISE_STATE_DIR=str(root/"state"),MISE_YES="1",MISE_AUTO_INSTALL="0",MISE_SELF_UPDATE_AUTO="0",MISE_DOWNLOAD_CACHE="1",MISE_HTTP_RETRIES="0",MISE_HTTP_TIMEOUT="60",MISE_HTTP_DOWNLOAD_TIMEOUT="120",MISE_LOCKFILE="0",MISE_COLOR="0",MISE_LOG_LEVEL="info")
 for n in ["config","state"]: (root/n).mkdir()
 def ops(label, data, cache, config=CONFIG, offline=False, expect=0):
  work=root/("work "+label);work.mkdir()
  (work/"mise.toml").write_text(config,encoding="utf-8")
  env={**base,"MISE_DATA_DIR":str(data),"MISE_CACHE_DIR":str(cache),"MISE_OFFLINE":"1" if offline else "0"}
  if offline: env.update(HTTPS_PROXY="http://127.0.0.1:1",HTTP_PROXY="http://127.0.0.1:1",ALL_PROXY="http://127.0.0.1:1",NO_PROXY="")
  def run(args):
   p=subprocess.run([str(exe),*args],cwd=work,env=env,capture_output=True,text=True,timeout=180)
   # Only digest and bounded error type; no acquired program output.
   out=p.stdout+"\n"+p.stderr
   print("UAE_COMMAND "+json.dumps({"label":label,"args":args,"exit":p.returncode,"log_sha256":hx(out.encode()),"diagnostic":out[-4000:] if p.returncode else p.stdout.strip()[-500:]}),flush=True)
   return p
  if label=="online":
   ver=run(["--version"]);req(ver.returncode==0 and "2026.12.13" in ver.stdout,"mise version",version=ver.stdout.strip())
  # Trust only this synthetic explicit configuration.
  t=run(["trust"])
  req(t.returncode==0,label+" trust")
  result=run(["install","http:reference"])
  req((result.returncode==0)==(expect==0),label+" result",exit=result.returncode)
  if expect:
   req(not any(p.is_file() and (p.name.lower().endswith((".exe",".dll")) if WINDOWS else p.name=="task") for p in (data/"installs").rglob("*")),label+" no installed reference binary")
   return None
  q=run(["where","http:reference"])
  req(q.returncode==0,label+" where")
  return P(q.stdout.strip())
 def files(p):
  return {str(x.relative_to(p)).replace(os.sep,"/"):sha(x) for x in p.rglob("*") if x.is_file() and ".mise-bins" not in x.parts}
 # Establish independent oracle from exact publisher archive (not execution).
 ref=root/("ref.zip" if WINDOWS else "ref.tar.gz")
 urllib.request.urlretrieve(pin["url"],ref)
 req(sha(ref)==pin["checksum"].split(":")[1] and ref.stat().st_size==pin["size"],"reference archive",sha256=sha(ref),bytes=ref.stat().st_size)
 if WINDOWS:
  with zipfile.ZipFile(ref) as z: oracle={i.filename:hx(z.read(i)) for i in z.infolist() if not i.is_dir()}
 else:
  with tarfile.open(ref) as z:oracle={i.name.removeprefix("./"):hashlib.file_digest(z.extractfile(i),"sha256").hexdigest() for i in z.getmembers() if i.isfile()}
 cache=root/"cache"
 installed=ops("online",root/"data-online",cache)
 observed=files(installed)
 missing=sorted(k for k,v in oracle.items() if observed.get(k)!=v)
 req(not missing,"independent member readback",expected=len(oracle),actual=len(observed),missing=missing[:10],oracle_digest=hx(json.dumps(oracle,sort_keys=True).encode()))
 fresh=ops("offline fresh install",root/"data-offline",cache,offline=True)
 observed2=files(fresh)
 req(all(observed2.get(k)==v for k,v in oracle.items()),"offline fresh extraction identical",expected=len(oracle),actual=len(observed2))
 # Positive cache verification uses pinned checksum and different install root.
 bad=CONFIG.replace(pin["checksum"],"sha256:"+"0"*64)
 ops("wrong digest",root/"data-bad",root/"cache-bad",config=bad,expect=1)
 ops("offline cold",root/"data-cold",root/"cache-cold",offline=True,expect=1)
 # Corrupt the actual CAS file and ensure offline cannot reinstall it.
 candidates=[p for p in cache.rglob("*") if p.is_file() and p.stat().st_size==pin["size"] and sha(p)==pin["checksum"].split(":")[1]]
 req(bool(candidates),"exact cached archive",count=len(candidates))
 for p in candidates:
  with p.open("r+b") as f:
   old=f.read(1);f.seek(0);f.write(bytes([old[0]^1]))
 ops("offline tampered",root/"data-tampered",cache,offline=True,expect=1)
 print("UAE_COMPLETE "+json.dumps({"platform":PLATFORM,"python":sys.version.split()[0],"runner":os.environ.get("ImageOS"),"image_version":os.environ.get("ImageVersion"),"run":os.environ.get("GITHUB_RUN_ID")}),flush=True)
