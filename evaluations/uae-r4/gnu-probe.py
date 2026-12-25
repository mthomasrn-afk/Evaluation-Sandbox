import json,os,pathlib,hashlib,urllib.request,subprocess,concurrent.futures,tempfile,re
here=pathlib.Path(__file__).resolve().parent;out=pathlib.Path('r4-qualification');out.mkdir(exist_ok=True)
pins=json.loads((here/'gnu-pins.json').read_text())
tar_path=pathlib.Path(os.environ['SystemRoot'])/'System32/tar.exe'
if not tar_path.is_file():tar_path=pathlib.Path('C:/msys64/usr/bin/bsdtar.exe')
if not tar_path.is_file():raise RuntimeError('prior qualified extraction tool unavailable')
print(subprocess.check_output([str(tar_path),'--version'],text=True).strip(),flush=True)
pins=[p for p in pins if not any(p['filename'].startswith('mingw-w64-ucrt-x86_64-'+n+'-') for n in ['tcl','tk','tzdata','mpdecimal','libyaml'])]
def sha(p):return hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
from contextlib import nullcontext
# Fresh ephemeral hosted runner owns cleanup; avoid unbounded Python deletion during job timeout.
with nullcontext(tempfile.mkdtemp(prefix='r4-existing-gnu-')) as d:
 root=pathlib.Path(d);stage=root/'stage';stage.mkdir();install=root/'host';install.mkdir();records=[]
 def fetch(row):
  p=stage/row['filename']
  with urllib.request.urlopen(row['url'],timeout=180) as r,p.open('wb') as f:
   import shutil;shutil.copyfileobj(r,f)
  if p.stat().st_size!=row['bytes'] or sha(p)!=row['sha256']:raise RuntimeError('existing pin mismatch')
  return p
 with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex: files=list(ex.map(fetch,pins))
 for f in files:
  if 'cc-libs-' in f.name:
   records.append({'file':f.name,'sha256':sha(f),'bytes':f.stat().st_size,'extract_exit':None,'metapackage_no_payload':True});continue
  # Only extract native build/runtime payloads, skip docs and locales (no redistributed archive).
  print('EXTRACT',f.name,flush=True)
  z=subprocess.run([str(tar_path),'-xf',str(f),'-C',str(install),'--exclude','ucrt64/share/doc/*','--exclude','ucrt64/share/man/*','--exclude','ucrt64/share/locale/*','ucrt64'],capture_output=True)
  if z.returncode:raise RuntimeError('package extraction failed '+f.name+' '+z.stderr.decode(errors='replace')[:240])
  records.append({'file':f.name,'sha256':sha(f),'bytes':f.stat().st_size,'extract_exit':z.returncode})
 bin=install/'ucrt64/bin';env=os.environ.copy();env['PATH']=str(bin)+';'+env['SystemRoot']+'\\System32;'+env['SystemRoot']
 def run(args,required=True):
  r=subprocess.run(list(map(str,args)),cwd=root,env=env,capture_output=True,text=True,timeout=120)
  if required and r.returncode:raise RuntimeError('native probe failed '+pathlib.Path(args[0]).name+' '+str(r.returncode))
  return r
 versions={}
 for name,flag in [('rustc.exe','-vV'),('cargo.exe','-V'),('gcc.exe','-dumpmachine'),('objdump.exe','--version')]:
  r=run([bin/name,flag]);versions[name]={'sha256':sha(bin/name),'output':r.stdout.strip(),'exit':r.returncode}
 if 'release: 1.100.1' not in versions['rustc.exe']['output'] or 'x86_64-pc-windows-gnu' not in versions['rustc.exe']['output']:raise RuntimeError('wrong existing GNU compiler')
 (root/'probe.c').write_text('int native_fixture(void){return 42;}\n')
 (root/'probe.rs').write_text('unsafe extern "C" { fn native_fixture() -> i32; } fn main(){assert_eq!(unsafe {native_fixture()},42); println!("GNU_UCRT_NATIVE_OK");}\n')
 run([bin/'gcc.exe','-c','probe.c','-o','probe.o']);run([bin/'ar.exe','rcs','libfixture.a','probe.o'])
 run([bin/'rustc.exe','--edition=2024','--target','x86_64-pc-windows-gnu','-L','native=.','-l','static=fixture','-C','linker='+str(bin/'gcc.exe'),'probe.rs','-o','probe.exe'])
 result=run([root/'probe.exe']);imp=run([bin/'objdump.exe','-p','probe.exe']);dlls=sorted(set(re.findall(r'DLL Name:\s*(\S+)',imp.stdout)))
 if result.stdout.strip()!='GNU_UCRT_NATIVE_OK' or any(re.match(r'(?i)(vcruntime|msvcp|msvcr)\d',x) for x in dlls):raise RuntimeError('synthetic GNU witness unexpected')
 artifact={'extractor':str(tar_path.name),'platform':'Windows native x64','toolchain_pins':records,'versions':versions,'synthetic_c_rust_link_run_exit':result.returncode,'stdout':result.stdout.strip(),'binary_sha256':sha(root/'probe.exe'),'imported_dlls':dlls,'bundled_dll_candidates':[{'filename':x,'sha256':sha(bin/x)} for x in dlls if (bin/x).is_file()],'scope':'Existing pinned GNU/UCRT toolchain witness only; no mise full GNU build or runtime redistribution clearance. No output binary or toolchain published.'}
 (out/'gnu-probe.json').write_text(json.dumps(artifact,indent=2)+'\n')
 print(json.dumps({'status':'PASS','versions':versions,'imports':dlls},sort_keys=True))
