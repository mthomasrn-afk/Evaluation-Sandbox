"""Windows-2025 WSL2 synthetic portability witness, no host virtualization changes."""
import subprocess as sp,pathlib as p,hashlib,json,os,sys,tempfile,gzip,shutil,re,time
method=p.Path(__file__).resolve().parent
stage=p.Path(sys.argv[1]).resolve()
out=p.Path(sys.argv[2]).resolve(); out.mkdir(parents=True,exist_ok=True)
work=p.Path(tempfile.mkdtemp(prefix='sf-docker-l04-',dir=os.environ['RUNNER_TEMP']))
name='SF-Docker-L04-Portability-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT']
wsl=str(p.Path(os.environ['SYSTEMROOT'])/'System32'/'wsl.exe')
records=[]
result={'runner_os':os.getenv('RUNNER_OS'),'image_os':os.getenv('ImageOS'),'image_version':os.getenv('ImageVersion'),'runner_arch':os.getenv('RUNNER_ARCH'),'run':os.getenv('GITHUB_RUN_ID'),'commit':os.getenv('GITHUB_SHA'),'commands':records,'disposition':'NOT_ESTABLISHED'}
owned=False
def decode(b):
 if not b:return ''
 if b.count(b'\x00')>len(b)//5:return b.decode('utf-16le',errors='replace').replace('\x00','').strip()
 return b.decode('utf-8',errors='replace').replace('\x00','').strip()
def save(): (out/'windows-result.json').write_text(json.dumps(result,sort_keys=True,indent=2),encoding='utf-8')
def run(label,args,timeout=180,required=True):
 t=time.monotonic()
 try:
  pp=sp.run(args,stdout=sp.PIPE,stderr=sp.PIPE,timeout=timeout)
  rec={'label':label,'exit':pp.returncode,'stdout':decode(pp.stdout),'stderr':decode(pp.stderr)}
 except sp.TimeoutExpired as e:rec={'label':label,'exit':None,'timeout':True,'stdout':decode(e.stdout),'stderr':decode(e.stderr)}
 except OSError as e:rec={'label':label,'exit':None,'error':type(e).__name__,'winerror':getattr(e,'winerror',None)}
 rec['ms']=round((time.monotonic()-t)*1000)
 for k in ('stdout','stderr'):
  if k in rec:rec[k]=rec[k].replace(str(work),'[owned temp]').replace(str(stage),'[synthetic transfer]').replace(str(p.Path.cwd()),'[checkout]')[:12000]
 records.append(rec); save();print(json.dumps(rec,sort_keys=True),flush=True)
 if required and rec['exit']!=0:raise RuntimeError(label+' failed')
 return rec
def guest(label,args,timeout=180,required=True):return run(label,[wsl,'-d',name,'-u','root','--exec',*args],timeout,required)
def sha(q):return hashlib.file_digest(q.open('rb'),'sha256').hexdigest()
def download(url,dest,expected,n=None):
 run('download-'+dest.name,['curl.exe','-fLsS','--retry','2','--connect-timeout','30','--max-time','300',url,'-o',str(dest)],330)
 assert sha(dest)==expected and (n is None or dest.stat().st_size==n)
 result[dest.name]={'sha256':expected,'bytes':dest.stat().st_size,'source':url};save()
try:
 run('native-host',['powershell.exe','-NoProfile','-Command',"$o=Get-CimInstance Win32_OperatingSystem; [PSCustomObject]@{Caption=$o.Caption;Version=$o.Version;BuildNumber=$o.BuildNumber} | ConvertTo-Json -Compress"])
 run('wsl-version',[wsl,'--version'])
 initial=run('initial-distros',[wsl,'--list','--verbose'],required=False)
 assert name not in initial.get('stdout','')
 meta=json.loads((stage/'image-identity.json').read_text())
 assert meta['sha256']=='b3c6ce890637e9c0748f5e47986d84d4ea994d0452b4bf22e18b0cc7d4a09ad1' and meta['bytes']==129722880 and meta['image_id']=='sha256:9e8cb346c35ee4e668c763c98be3458f2daa4925df1a683dc6d91c6d8565e22e'
 assert sha(stage/'image.tar')==meta['sha256'] and (stage/'image.tar').stat().st_size==meta['bytes']
 assert sha(stage/'linux.json')==meta['normalized_sha256']=='8de83f3ce6943cb3c7081aacbb99d95caa8e88f8a549ca586fecf246fb9f4a5e'
 result['transferred_image']=meta;save()
 base='https://cloud-images.ubuntu.com/wsl/releases/noble/current/'
 rootfs=work/'noble.tar.gz';tar=work/'noble.tar'
 download(base+'ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz',rootfs,'8251e27ffff381a4af5f41dcb94d867de3e0d9774a9241908ab34555d99315ea')
 with gzip.open(rootfs,'rb') as f,tar.open('wb') as g:shutil.copyfileobj(f,g,1024*1024)
 result['rootfs_tar']={'sha256':sha(tar),'bytes':tar.stat().st_size};save()
 install=work/'guest';install.mkdir()
 owned=True
 run('import-WSL2',[wsl,'--import',name,str(install),str(tar),'--version','2'],300)
 guest('actual-native-guest',['/bin/sh','-c','uname -srm; cat /etc/os-release'])
 ll=run('verify-distro-version',[wsl,'--list','--verbose'])
 assert any(name in line and re.search(r'\s2\s*$',line) for line in ll['stdout'].splitlines())
 result['guest_version_2']=True;save()
 # Initial online staging, exact retained public Engine distribution and compatible host prerequisites.
 engine=stage/'engine.zip'
 assets=json.loads((method/'release-assets.json').read_text())
 a=next(x for x in assets['assets'] if 'Execution_Substrate' in x['filename'])
 download(a['url'],engine,a['sha256'],a['bytes'])
 for f in ['engine_stage.py','qualification.sh','executable-pins.json']:
  # Windows checkout may use CRLF; the guest shell script must retain canonical LF bytes.
  if f=='qualification.sh':
   (stage/f).write_bytes((method/f).read_bytes().replace(b'\r\n',b'\n'))
  else:shutil.copyfile(method/f,stage/f)
 loc=guest('wsl-stage-path',['wslpath','-a',str(stage)]).get('stdout','').strip()
 assert loc.startswith('/mnt/') and '\n' not in loc
 guest('copy-staged-public-inputs',['bash','-c','set -eu; mkdir -p /opt/sf-l04; cp -a "$1"/. /opt/sf-l04/; chmod +x /opt/sf-l04/qualification.sh','--',loc],300)
 guest('host-prerequisites',['bash','-c',"""set -eu; export DEBIAN_FRONTEND=noninteractive; pkgs='iptables nftables libseccomp2 libsystemd0 libc6 init-system-helpers util-linux python3 iproute2 ca-certificates'; missing=''; for p in $pkgs; do if ! dpkg -s "$p" 2>/dev/null | grep -q 'Status: install ok installed'; then missing="$missing $p"; fi; done; if [ -n "$missing" ]; then apt-get -q update && apt-get -q install -y --no-install-recommends $missing; fi; dpkg-query -W $pkgs; printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d"""],600)
 guest('verify-and-extract-engine',['python3','/opt/sf-l04/engine_stage.py','/opt/sf-l04'],180)
 # Isolation begins here. Two clean owned daemon states, same guest host and identical image.
 wit=guest('isolated-double-import',['unshare','--net','--','bash','/opt/sf-l04/qualification.sh','guest','/opt/sf-l04','/opt/sf-l04'],600,False)
 dest=guest('wsl-output-path',['wslpath','-a',str(out)]).get('stdout','').strip()
 guest('copy-evidence',['bash','-c','set -eu; if [ -d /opt/sf-l04/evidence ]; then cp -a /opt/sf-l04/evidence "$1"/; fi','--',dest],120,False)
 if wit['exit']==0:
  for f in ['wsl-1-build.json','wsl-1-run.json','wsl-2-build.json','wsl-2-run.json']:
   assert sha(out/'evidence'/f)==meta['normalized_sha256']
  result['disposition']='PASS_BOUNDED';result['two_clean_daemon_states']=True
 else:result['disposition']='BLOCKED_OR_FAILED_EXECUTION'
except Exception as e:
 result['error_type']=type(e).__name__;result['error']=str(e).replace(str(work),'[owned temp]')[:300]
finally:
 if owned:
  removed=run('cleanup-owned-distro',[wsl,'--unregister',name],180,False)
  last=run('post-cleanup-distros',[wsl,'--list','--verbose'],60,False)
  result['owned_guest_removed']=name not in last.get('stdout','') and (removed.get('exit')==0 or 'no installed distributions' in last.get('stdout','').lower())
 else:result['owned_guest_removed']=True
 shutil.rmtree(work,ignore_errors=True);save()
 print('L04_PORTABILITY_FINAL '+json.dumps({k:v for k,v in result.items() if k!='commands'},sort_keys=True),flush=True)
if result['disposition']!='PASS_BOUNDED' or not result['owned_guest_removed']:sys.exit(1)
