# SPDX-License-Identifier: MIT
"""Synthetic narrowly scoped witness for Cargo creating registry bookkeeping."""
import hashlib,json,os,pathlib,subprocess,tempfile,sys,shutil
p=pathlib.Path; H=lambda b:hashlib.sha256(b).hexdigest()
root=p.Path(tempfile.mkdtemp(prefix='cargo-cache-probe-',dir=os.environ.get('RUNNER_TEMP')))
out=p.Path.cwd()/'uae-r3-evidence';out.mkdir(exist_ok=True)
assert os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ARCH')=='X64'
e={k:v for k,v in os.environ.items() if not any(x in k.upper() for x in ('TOKEN','SECRET','PASSWORD','CREDENTIAL','AUTH','GITHUB_','_PROXY'))}
e['CARGO_NET_OFFLINE']='true';e['RUSTUP_TOOLCHAIN']='1.100.1'
e.update(HTTP_PROXY='http://127.0.0.1:9',HTTPS_PROXY='http://127.0.0.1:9',ALL_PROXY='http://127.0.0.1:9',NO_PROXY='')
receipts=[]
def run(name,args,cwd,env):
 q=subprocess.run(args,cwd=cwd,env=env,capture_output=True,timeout=180)
 receipts.append({'step':name,'exit':q.returncode,'stdout_sha256':H(q.stdout),'stderr_sha256':H(q.stderr)})
 return q.returncode,q.stdout
# Provision compiler only before cold phase.
rc,b=run('rustc',['rustc','-vV'],root,e)
if rc or b'release: 1.100.1' not in b:
 e0={k:v for k,v in e.items() if not k.endswith('_PROXY') and k!='CARGO_NET_OFFLINE'}
 rc,_=run('toolchain',['rustup','toolchain','install','1.100.1','--profile','minimal'],root,e0);assert rc==0
rc,b=run('rustc_identity',['rustc','-vV'],root,e);assert rc==0 and b'20ddd01716a87c0fcf06ae4752d85a4abc15bcdf' in b
vendor=root/'vendor';dep=vendor/'r3-probe-dep-1.0.0';(dep/'src').mkdir(parents=True)
files={'Cargo.toml':b'[package]\nname="r3-probe-dep"\nversion="1.0.0"\nedition="2021"\n[lib]\npath="src/lib.rs"\n','src/lib.rs':b'pub fn value() -> u32 { 37 }\n'}
for n,b in files.items():(dep/n).write_bytes(b)
# Synthetic package checksum is deterministic fixture binding; no publisher claim.
package=H(b'R3 synthetic crate description'+b''.join(files.values()))
(dep/'.cargo-checksum.json').write_text(json.dumps({'files':{n:H(b) for n,b in files.items()},'package':package}))
app=root/'app';(app/'src').mkdir(parents=True)
(app/'Cargo.toml').write_text('[package]\nname="r3-probe"\nversion="0.1.0"\nedition="2021"\n[dependencies]\nr3-probe-dep="=1.0.0"\n')
(app/'src/main.rs').write_text('fn main(){assert_eq!(r3_probe_dep::value(),37);}\n')
def cfg(home):
 home.mkdir();(home/'config.toml').write_text('[source.crates-io]\nreplace-with="local"\n[source.local]\ndirectory='+json.dumps(str(vendor).replace('\\','/'))+'\n[net]\noffline=true\n')
def inv(home):
 q=home/'registry'
 return {'exists':q.exists(),'members':[{'path':x.relative_to(q).as_posix(),'kind':'directory' if x.is_dir() else 'file','bytes':x.stat().st_size if x.is_file() else None,'sha256':H(x.read_bytes()) if x.is_file() else None} for x in sorted(q.rglob('*'))] if q.exists() else []}
first=root/'first';cfg(first);ee=dict(e,CARGO_HOME=str(first))
rc,_=run('synthetic_lock_creation',['cargo','generate-lockfile','--offline'],app,ee);assert rc==0
shutil.rmtree(first)
cold=root/'cold';cfg(cold);ee=dict(e,CARGO_HOME=str(cold),CARGO_TARGET_DIR=str(root/'target'))
before=inv(cold)
q=root/'quarantine';dep.rename(q)
try:rc,_=run('missing_directory',['cargo','metadata','--frozen','--format-version','1'],app,ee);assert rc!=0
finally:q.rename(dep)
negative=inv(cold)
rc,_=run('metadata',['cargo','metadata','--frozen','--format-version','1'],app,ee);assert rc==0
metadata=inv(cold)
rc,_=run('build',['cargo','build','--frozen'],app,ee);assert rc==0
after=inv(cold)
# Only registry bookkeeping is allowed, no downloaded .crate, index/source files/cache payloads.
unexpected=[r for r in after['members'] if r['kind']=='file' and r['path'] not in ('CACHEDIR.TAG',)]
record={'source':'Synthetic local directory source, same Cargo frozen mode; no product rebuild. Tests directory bookkeeping hypothesis, not retrospective observation of previous build cache.','runner_os':os.getenv('RUNNER_OS'),'run':os.getenv('GITHUB_RUN_ID'),'sha':os.getenv('GITHUB_SHA'),'before':before,'after_missing':negative,'after_metadata':metadata,'after_build':after,'unexpected_registry_payloads':unexpected,'receipts':receipts,'disposition':'PASS' if not unexpected else 'HOLD'}
(out/'cache-probe.json').write_text(json.dumps(record,indent=2,sort_keys=True))
print('cache bookkeeping probe:',record['disposition'],len(after['members']),flush=True)
sys.exit(0 if not unexpected else 1)
