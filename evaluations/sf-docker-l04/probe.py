# SPDX-License-Identifier: MIT
"""Hosted WSL2 feasibility only; no feature changes or virtualization workarounds."""
import subprocess as sp, pathlib as p, json, os, hashlib, urllib.request, gzip, shutil, tempfile, re, sys, time
out=p.Path('l04-result.json')
work=p.Path(tempfile.mkdtemp(prefix='sf-docker-l04-',dir=os.environ['RUNNER_TEMP']))
name='SF-Docker-L04-'+os.environ['GITHUB_RUN_ID']
url='https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/x86_64/alpine-minirootfs-3.23.8-x86_64.tar.gz'
result={'runner_os':os.getenv('RUNNER_OS'),'image_os':os.getenv('ImageOS'),'image_version':os.getenv('ImageVersion'),'runner_arch':os.getenv('RUNNER_ARCH'),'commit':os.getenv('GITHUB_SHA'),'run':os.getenv('GITHUB_RUN_ID'),'rootfs_url':url,'commands':[]}
def dec(b):
 if not b:return ''
 if b.count(b'\x00')>len(b)//5:
  return b.decode('utf-16-le',errors='replace').replace('\x00','').strip()
 return b.decode('utf-8',errors='replace').replace('\x00','').strip()
def record(label,args,timeout=90):
 st=time.monotonic()
 try:
  p0=sp.run(args,stdout=sp.PIPE,stderr=sp.PIPE,timeout=timeout)
  r={'label':label,'exit':p0.returncode,'stdout':dec(p0.stdout),'stderr':dec(p0.stderr)}
 except sp.TimeoutExpired as e:r={'label':label,'exit':None,'timeout':True,'stdout':dec(e.stdout),'stderr':dec(e.stderr)}
 except OSError as e:r={'label':label,'exit':None,'error_type':type(e).__name__,'winerror':getattr(e,'winerror',None)}
 for k in ('stdout','stderr'):
  if k in r:r[k]=r[k].replace(str(work),'[owned temporary workspace]')[:1600]
 r['ms']=round((time.monotonic()-st)*1000);result['commands'].append(r);out.write_text(json.dumps(result,sort_keys=True,indent=2),encoding='utf-8')
 print(json.dumps(r,sort_keys=True),flush=True)
 return r
wsl=str(p.Path(os.environ['SYSTEMROOT'])/'System32'/'wsl.exe')
import_started=False
try:
 record('native-host',['powershell.exe','-NoProfile','-Command',"$o=Get-CimInstance Win32_OperatingSystem; $c=Get-CimInstance Win32_Processor | Select-Object -First 1; [PSCustomObject]@{Caption=$o.Caption;Version=$o.Version;BuildNumber=$o.BuildNumber;VirtualizationFirmwareEnabled=$c.VirtualizationFirmwareEnabled;VMMonitorModeExtensions=$c.VMMonitorModeExtensions;SecondLevelAddressTranslationExtensions=$c.SecondLevelAddressTranslationExtensions} | ConvertTo-Json -Compress"])
 record('wsl-version',[wsl,'--version']);record('wsl-status',[wsl,'--status']);record('initial-distro-list',[wsl,'--list','--verbose'])
 # Fetch exact official minirootfs and publisher checksum. No public redistribution.
 archive=work/'guest.tar.gz'; tar=work/'guest.tar'
 with urllib.request.urlopen(url+'.sha256',timeout=60) as r: checksum=r.read(4096).decode('ascii')
 expected=checksum.split()[0];assert re.fullmatch(r'[a-f0-9]{64}',expected)
 with urllib.request.urlopen(url,timeout=120) as r,archive.open('wb') as f:shutil.copyfileobj(r,f)
 digest=hashlib.file_digest(archive.open('rb'),'sha256').hexdigest()
 if digest!=expected:raise ValueError('rootfs digest mismatch')
 with gzip.open(archive,'rb') as r,tar.open('wb') as f:shutil.copyfileobj(r,f)
 result['rootfs']={'bytes':archive.stat().st_size,'expected_sha256':expected,'actual_sha256':digest,'tar_sha256':hashlib.file_digest(tar.open('rb'),'sha256').hexdigest()}
 install=work/'guest';install.mkdir();import_started=True
 imp=record('import-explicit-WSL2',[wsl,'--import',name,str(install),str(tar),'--version','2'],180)
 guest=record('native-guest-execution',[wsl,'-d',name,'--exec','/bin/sh','-c','uname -srm; printf SF_DOCKER_L04_GUEST_OK'],90)
 lst=record('post-import-WSL-version',[wsl,'--list','--verbose'])
 verified_version=any(name in line and re.search(r'\s2\s*$',line) for line in lst.get('stdout','').splitlines())
 result['guest_verified']=imp.get('exit')==0 and guest.get('exit')==0 and 'SF_DOCKER_L04_GUEST_OK' in guest.get('stdout','') and verified_version
 result['disposition']='GUEST_AVAILABLE' if result['guest_verified'] else 'BLOCKED_INFRASTRUCTURE' if imp.get('exit') not in (0,None) and re.search(r'HCS_E_HYPERV_NOT_INSTALLED|0x80370102|0x80370114|virtuali[sz]ation|Virtual Machine Platform|not supported|0x80070422',imp.get('stdout','')+' '+imp.get('stderr',''),re.I) else 'NOT_ESTABLISHED'
except Exception as e:
 result['disposition']='PROBE_ERROR';result['error_type']=type(e).__name__
finally:
 if import_started:
  record('owned-distro-cleanup',[wsl,'--unregister',name],90)
  record('final-distro-list',[wsl,'--list','--verbose'])
 shutil.rmtree(work,ignore_errors=True)
 result['fixture_removed']=not work.exists()
 out.write_text(json.dumps(result,sort_keys=True,indent=2),encoding='utf-8')
 print('L04_FINAL '+json.dumps(result,sort_keys=True),flush=True)
