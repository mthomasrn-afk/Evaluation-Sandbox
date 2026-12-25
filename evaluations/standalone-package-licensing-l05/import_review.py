# SPDX-License-Identifier: MIT
"""Generic dependency/package import witness only. No geometry or consumer operation."""
import json, pathlib, platform, tempfile, subprocess, urllib.request, hashlib, sys, os, time
from resource_projection import build
HERE=pathlib.Path(__file__).resolve().parent
PINS=json.loads((HERE/'pins.json').read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def run(cmd,root,env):
    p=subprocess.run(list(map(str,cmd)),cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120)
    data=p.stdout or b''
    return p.returncode,data,{'exit':p.returncode,'output_sha256':hashlib.sha256(data).hexdigest(),'output_bytes':len(data)}
def main():
    p_name=platform.system();r={'platform':p_name,'arch':platform.machine(),'python':platform.python_version(),'cases':{},'package_records':[]}
    try:
        require(p_name in ('Windows','Linux') and platform.python_version()==('3.11.9' if p_name=='Windows' else '3.11.14') and platform.machine().lower() in ('x86_64','amd64'),'unsupported platform')
        with tempfile.TemporaryDirectory(prefix='pkg_import_review_') as x:
            root=pathlib.Path(x);wheelhouse=root/'wheels';wheelhouse.mkdir()
            prefix='win_amd64' if p_name=='Windows' else 'manylinux'
            selected=[p for p in PINS if prefix in p['filename'] or p['filename'].startswith('trimesh-')]
            require(len(selected)==5,'unexpected pin set')
            files={}
            for p in selected:
                out=wheelhouse/p['filename'];h=hashlib.sha256();n=0
                with urllib.request.urlopen(p['upstream_url'],timeout=90) as f,out.open('xb') as o:
                    for b in iter(lambda:f.read(1024*1024),b''):
                        n+=len(b);require(n<=p['bytes'],'oversize asset');h.update(b);o.write(b)
                require(n==p['bytes'] and h.hexdigest()==p['sha256'],'digest mismatch')
                files[p['filename'].split('-')[0]]=out
                r['package_records'].append({k:p[k] for k in ('filename','bytes','sha256')})
            projected=wheelhouse/'trimesh-5.2.6-1dfmeshreview-py3-none-any.whl'
            r['projection']=build(files['trimesh'],projected)
            second=wheelhouse/'repeat.whl';q=build(files['trimesh'],second)
            require(q['private_review']['sha256']==r['projection']['private_review']['sha256'],'projection repeat mismatch');second.unlink()
            e={k:v for k,v in os.environ.items() if k.upper() in ('PATH','SYSTEMROOT','WINDIR','COMSPEC','PATHEXT','SYSTEMDRIVE','HOME','USERPROFILE','TEMP','TMP','TMPDIR','LANG','LC_ALL','TZ')}
            e.update({'PIP_CONFIG_FILE':os.devnull,'PIP_NO_INDEX':'1','PIP_NO_CACHE_DIR':'1','PIP_DISABLE_PIP_VERSION_CHECK':'1','PYTHONNOUSERSITE':'1','HTTP_PROXY':'http://127.0.0.1:9','HTTPS_PROXY':'http://127.0.0.1:9'})
            v=root/'venv';rc,_,r['venv']=run([sys.executable,'-m','venv',v],root,e);require(rc==0,'venv failed')
            py=v/('Scripts/python.exe' if p_name=='Windows' else 'bin/python')
            # Deliberate isolated import experiment, not a valid declared dependency installation.
            rc,_,r['minimal_install']=run([py,'-m','pip','install','--no-index','--no-deps',files['numpy'],files['python_fcl'],projected],root,e);require(rc==0,'minimal install failed')
            rc,data,case=run([py,'-c','import importlib.util,importlib,json,sys; r={"cython_absent":importlib.util.find_spec("Cython") is None,"scipy_absent":importlib.util.find_spec("scipy") is None}; import numpy; import fcl; import trimesh; r.update({"numpy_import":True,"fcl_import":True,"trimesh_import":True,"cython_loaded":any(k=="Cython" or k.startswith("Cython.") for k in sys.modules),"scipy_loaded":any(k=="scipy" or k.startswith("scipy.") for k in sys.modules)}); print(json.dumps(r,sort_keys=True))'],root,e)
            if rc==0:case['observed']=json.loads(data.decode())
            r['cases']['minimal_import_only']=case
            # Preserve declared metadata; pip check reports missing declared Cython.
            rc,data,case=run([py,'-m','pip','check'],root,e)
            case['mentions_cython']=b'cython' in data.lower();r['cases']['minimal_declared_dependencies']=case
            rc,_,r['baseline_install']=run([py,'-m','pip','install','--no-index','--no-deps',files['cython'],files['scipy']],root,e);require(rc==0,'baseline dependency install failed')
            rc,data,case=run([py,'-c','import json,numpy,fcl,trimesh,Cython,scipy; print(json.dumps({"imports":True,"Cython":Cython.__version__,"SciPy":scipy.__version__,"NumPy":numpy.__version__}))'],root,e)
            if rc==0:case['observed']=json.loads(data.decode())
            r['cases']['with_declared_dependencies_import_only']=case
            rc,_,case=run([py,'-m','pip','check'],root,e);r['cases']['full_declared_dependencies']=case
        r['cleanup_verified']=not root.exists()
    except Exception as exc:
        r['error_class']=type(exc).__name__
        if 'root' in locals():r['cleanup_verified']=not root.exists()
    print('PACKAGE_IMPORT_RECEIPT='+json.dumps(r,sort_keys=True,separators=(',',':')))
    return 0 if all(r.get('cases',{}).get(k,{}).get('exit')==0 for k in ('minimal_import_only','with_declared_dependencies_import_only','full_declared_dependencies')) else 1
if __name__=='__main__':sys.exit(main())
