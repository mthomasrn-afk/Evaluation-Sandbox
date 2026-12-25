"""Exact qualified MSYS2 GNU/UCRT package stage; safe stream extraction, no tar CLI patterns."""
from pathlib import Path,PurePosixPath
import json,hashlib,urllib.request,concurrent.futures,subprocess,os,tarfile,shutil,re
from compression import zstd
def sha(p):return hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
def prepare(work,emit):
 here=Path(__file__).resolve().parent
 pins=json.loads((here/'gnu-pins.json').read_text())
 omit=['tcl','tk','tzdata','mpdecimal','libyaml']
 pins=[r for r in pins if not any(r['filename'].startswith('mingw-w64-ucrt-x86_64-'+x+'-') for x in omit)]
 pack=work/'gnu-dist';pack.mkdir();root=work/'gnu';root.mkdir();records=[];links=[]
 def fetch(r):
  p=pack/r['filename']
  for i in range(3):
   try:
    with urllib.request.urlopen(urllib.request.Request(r['url'],headers={'User-Agent':'pinned-public-evaluation'}),timeout=180) as f,p.open('wb') as out:shutil.copyfileobj(f,out)
    if p.stat().st_size!=r['bytes'] or sha(p)!=r['sha256']:raise ValueError('pin mismatch')
    return p
   except Exception:
    p.unlink(missing_ok=True)
    if i==2:raise
 with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:files=list(pool.map(fetch,pins))
 for f in files:
  count=0;start=0
  with zstd.ZstdFile(str(f),'rb') as zr,tarfile.open(fileobj=zr,mode='r|') as t:
   for m in t:
    n=m.name.removeprefix('./');p=PurePosixPath(n)
    if not p.parts or p.parts[0]!='ucrt64':continue
    if p.is_absolute() or '..' in p.parts or ':' in n or '\\' in n:raise ValueError('unsafe toolchain path')
    # Skip documentation/locales, not executable, include, lib, or required build data.
    if len(p.parts)>2 and p.parts[1]=='share' and p.parts[2] in ('doc','man','locale','info'):continue
    q=root.joinpath(*p.parts)
    if not q.resolve().is_relative_to(root.resolve()):raise ValueError('outside toolchain')
    if m.isdir():q.mkdir(parents=True,exist_ok=True);continue
    q.parent.mkdir(parents=True,exist_ok=True)
    if m.issym() or m.islnk():
     links.append((q,m.linkname,m.issym()));continue
    if not m.isfile():raise ValueError('unsupported native package object')
    data=t.extractfile(m)
    if q.exists():
     if hashlib.sha256(data.read()).hexdigest()!=sha(q):raise ValueError('nonidentical overlay')
    else:
     with q.open('xb') as out:shutil.copyfileobj(data,out)
    count+=1
  records.append({'filename':f.name,'archive_sha256':sha(f),'regular_files':count})
  emit('gnu-stage',{'packages':records,'decompression':'Python 3.14 stdlib Zstandard stream + tar metadata; no MSYS tar selected-member bug'})
 for q,target,symlink in links:
  dest=(q.parent/target if symlink else root/target.removeprefix('./')).resolve()
  if not dest.is_relative_to(root.resolve()) or not dest.exists():raise ValueError('unresolved confined toolchain link')
  if q.exists():continue
  if dest.is_dir():q.symlink_to(dest,target_is_directory=True)
  else:shutil.copyfile(dest,q)
 b=root/'ucrt64/bin'
 env={k:v for k,v in os.environ.items() if not re.search(r'(?i)(TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH|API_KEY|ACTIONS_RUNTIME|GITHUB_|_PROXY)',k)}
 env['PATH']=str(b)+';'+env['SystemRoot']+'\\System32;'+env['SystemRoot'];env.pop('RUSTUP_TOOLCHAIN',None)
 versions={}
 for name,flag in [('rustc.exe','-vV'),('cargo.exe','-V'),('gcc.exe','-dumpmachine'),('objdump.exe','--version')]:
  e=b/name; out=subprocess.check_output([str(e),flag],env=env,text=True,timeout=60)
  versions[name]={'sha256':sha(e),'stdout':out.strip()}
 if 'release: 1.100.1' not in versions['rustc.exe']['stdout'] or 'x86_64-pc-windows-gnu' not in versions['rustc.exe']['stdout']:raise RuntimeError('GNU identity mismatch')
 (work/'probe.c').write_text('int native_fixture(void){return 42;}\n');(work/'probe.rs').write_text('unsafe extern "C" { fn native_fixture() -> i32; } fn main(){assert_eq!(unsafe {native_fixture()},42); println!("GNU_UCRT_NATIVE_OK");}\n')
 def run(args):return subprocess.check_output([str(x) for x in args],cwd=work,env=env,text=True,timeout=120)
 run([b/'gcc.exe','-c','probe.c','-o','probe.o']);run([b/'ar.exe','rcs','libfixture.a','probe.o'])
 run([b/'rustc.exe','--edition=2024','--target','x86_64-pc-windows-gnu','-L','native=.','-l','static=fixture','-C','linker='+str(b/'gcc.exe'),'probe.rs','-o','probe.exe'])
 out=run([work/'probe.exe']);assert out.strip()=='GNU_UCRT_NATIVE_OK'
 imports=sorted(set(re.findall(r'DLL Name:\s*(\S+)',run([b/'objdump.exe','-p',work/'probe.exe']))))
 assert not any(re.match(r'(?i)(vcruntime|msvcp|msvcr)\d',x) for x in imports)
 emit('gnu-qualification',{'packages':records,'toolchain':versions,'synthetic_result':out.strip(),'imports':imports,'probe_sha256':sha(work/'probe.exe')})
 return b,env
