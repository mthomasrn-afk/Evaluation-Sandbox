# SPDX-License-Identifier: MIT
"""Ordinary generic SciPy package installation/import witness, no numerical operations."""
from pathlib import Path
import tempfile,sys,platform,hashlib,json,urllib.request,os,subprocess
from project import build
def require(ok,msg):
 if not ok:raise RuntimeError(msg)
def run(cmd,root,env):
 p=subprocess.run(list(map(str,cmd)),cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
 return p.returncode,p.stdout,{'exit':p.returncode,'output_sha256':hashlib.sha256(p.stdout).hexdigest(),'output_bytes':len(p.stdout)}
def main():
 plat=platform.system();r={'platform':plat,'python':platform.python_version(),'phase':'preflight'}
 try:
  require(platform.python_version()==('3.11.9' if plat=='Windows' else '3.11.14'),'python pin')
  with tempfile.TemporaryDirectory(prefix='generic_package_review_') as t:
   root=Path(t);selected=[x for x in json.loads(Path(__file__).with_name('pins.json').read_text()) if ('win_amd64' if plat=='Windows' else 'manylinux') in x['filename']]
   require(len(selected)==2,'pins');files={}
   for x in selected:
    a=root/x['filename'];h=hashlib.sha256();n=0
    with urllib.request.urlopen(x['upstream_url'],timeout=90) as q,a.open('xb') as o:
     for b in iter(lambda:q.read(1<<20),b''):h.update(b);n+=len(b);require(n<=x['bytes'],'size');o.write(b)
    require(n==x['bytes'] and h.hexdigest()==x['sha256'],'hash');files[x['filename'].split('-')[0]]=(a,x)
   src,pin=files['scipy'];dest=root/src.name.replace('1.16.3-','1.16.3-1fixtureaudit-');r['projection']=build(src,dest,pin)
   repeat=root/'repeat.whl';r2=build(src,repeat,pin);require(r2['sha256']==r['projection']['sha256'],'repeat');repeat.unlink()
   env={k:v for k,v in os.environ.items() if k.upper() in ('PATH','SYSTEMROOT','WINDIR','COMSPEC','PATHEXT','SYSTEMDRIVE','HOME','USERPROFILE','TEMP','TMP','TMPDIR','LANG','LC_ALL','TZ')}
   env.update({'PIP_CONFIG_FILE':os.devnull,'PIP_NO_INDEX':'1','PIP_NO_CACHE_DIR':'1','PIP_DISABLE_PIP_VERSION_CHECK':'1','PYTHONNOUSERSITE':'1','HTTP_PROXY':'http://127.0.0.1:9','HTTPS_PROXY':'http://127.0.0.1:9'})
   v=root/'venv';code,_,r['venv']=run([sys.executable,'-m','venv',v],root,env);require(code==0,'venv')
   py=v/('Scripts/python.exe' if plat=='Windows' else 'bin/python')
   code,_,r['install']=run([py,'-m','pip','install','--no-index','--no-deps',files['numpy'][0],dest],root,env);require(code==0,'install')
   code,_,r['pip_check']=run([py,'-m','pip','check'],root,env);require(code==0,'dependency check')
   code,b,r['import']=run([py,'-c','import json,numpy,scipy; print(json.dumps({"numpy":numpy.__version__,"scipy":scipy.__version__}))'],root,env);require(code==0,'ordinary import')
   r['versions']=json.loads(b);r['phase']='complete'
  r['cleanup']=not root.exists()
 except Exception as e:r['failure']=type(e).__name__;r['cleanup']=not root.exists() if 'root' in locals() else None
 print('FIXTURE_IMPORT_RECEIPT='+json.dumps(r,sort_keys=True,separators=(',',':')))
 return 0 if r['phase']=='complete' and r['cleanup'] else 1
if __name__=='__main__':sys.exit(main())
