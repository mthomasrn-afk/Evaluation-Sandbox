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
    if (r['bytes'] is not None and p.stat().st_size!=r['bytes']) or sha(p)!=r['sha256']:raise ValueError('pin mismatch')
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
  records.append({'filename':f.name,'archive_sha256':sha(f),'archive_bytes':f.stat().st_size,'regular_files':count})
  emit('gnu-stage',{'packages':records,'decompression':'Python 3.14 stdlib Zstandard stream + tar metadata; no MSYS tar selected-member bug'})
 for q,target,symlink in links:
  dest=(q.parent/target if symlink else root/target.removeprefix('./')).resolve()
  if not dest.is_relative_to(root.resolve()) or not dest.exists():raise ValueError('unresolved confined toolchain link')
  if q.exists():continue
  if dest.is_dir():q.symlink_to(dest,target_is_directory=True)
  else:shutil.copyfile(dest,q)
 b=root/'ucrt64/bin'
 env={k:v for k,v in os.environ.items() if not re.search(r'(?i)(TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH|API_KEY|ACTIONS_RUNTIME|GITHUB_|_PROXY)',k)}
 env['PATH']=str(b)+';'+env['SYSTEMROOT']+'\\System32;'+env['SYSTEMROOT'];env.pop('RUSTUP_TOOLCHAIN',None)
 versions={}
 # Record loader return codes and PE imports without exposing host-specific paths.
 import struct
 def imports(path):
  with path.open('rb') as f:
   def at(off,n):f.seek(off);return f.read(n)
   def u16(off):return struct.unpack('<H',at(off,2))[0]
   def u32(off):return struct.unpack('<I',at(off,4))[0]
   pe=u32(0x3c);assert at(pe,4)==b'PE\x00\x00'
   nsec=u16(pe+6);size=u16(pe+20);opt=pe+24;dirs=opt+(112 if u16(opt)==0x20b else 96)
   irva=u32(dirs+8);sects=[]
   for j in range(nsec):
    off=opt+size+j*40;vs,va,rs,rp=struct.unpack('<IIII',at(off+8,16));sects.append((va,max(vs,rs),rp))
   def rva(x):
    for va,len_,rp in sects:
     if va<=x<va+len_:return rp+x-va
    raise ValueError('unmapped PE RVA')
   if not irva:return []
   names=[]
   for j in range(2048):
    row=at(rva(irva)+20*j,20)
    if row==b'\x00'*20:break
    nr=struct.unpack('<IIIII',row)[3]
    name=at(rva(nr),512).split(b'\x00')[0].decode('ascii')
    if re.fullmatch(r'[A-Za-z0-9_.+-]+',name):names.append(name)
   return names
 closure={};system=Path(env['SYSTEMROOT'])/'System32'
 files={p.name.lower():p for p in b.iterdir() if p.is_file()}
 def crawl(p):
  if p.name.lower() in closure:return
  try:imps=imports(p)
  except Exception:closure[p.name.lower()]={'error':'PE parse failed'};return
  d={n:('PINNED' if n.lower() in files else 'SYSTEM' if (system/n).is_file() or n.lower().startswith(('api-ms-','ext-ms-')) else 'MISSING') for n in imps}
  closure[p.name.lower()]={'imports':d}
  for n in imps:
   if n.lower() in files:crawl(files[n.lower()])
 for name,flag in [('rustc.exe','-vV'),('cargo.exe','-V'),('gcc.exe','-dumpmachine'),('objdump.exe','--version')]:crawl(b/name)
 emit('gnu-pe-closure',closure)
 for name,flag in [('rustc.exe','-vV'),('cargo.exe','-V'),('gcc.exe','-dumpmachine'),('objdump.exe','--version')]:
  e=b/name
  try:
   proc=subprocess.run([str(e),flag],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60)
   versions[name]={'sha256':sha(e),'stdout':proc.stdout.decode(errors='replace').strip() if proc.returncode==0 else '', 'exit':proc.returncode,'exit_hex':hex(proc.returncode & 0xffffffff),'stderr_sha256':hashlib.sha256(proc.stderr).hexdigest(),'stderr_bytes':len(proc.stderr)}
  except OSError as exc:versions[name]={'winerror':getattr(exc,'winerror',None),'type':type(exc).__name__}
  emit('gnu-tool-probes',versions)
 if any(v.get('exit')!=0 for v in versions.values()):raise RuntimeError('pinned native tool launch failed')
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
