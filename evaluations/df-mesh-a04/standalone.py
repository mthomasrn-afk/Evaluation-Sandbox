# SPDX-License-Identifier: MIT
"""Standalone witness from prior public pins. No distribution upload or private companion transfer."""
import json,pathlib,platform,tempfile,subprocess,urllib.request,hashlib,sys,os,time,re,zipfile
HERE=pathlib.Path(__file__).resolve().parent
PRIOR=HERE.parent/'standalone-package-licensing-l05'
PINS=json.loads((PRIOR/'pins.json').read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok:raise RuntimeError(msg)
def run(cmd,root,env):
    t=time.monotonic();p=subprocess.run(list(map(str,cmd)),cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=180)
    d=p.stdout or b'';return p.returncode,d,{'exit':p.returncode,'output_sha256':sha(d),'output_bytes':len(d),'seconds':round(time.monotonic()-t,2)}
def get(url):return urllib.request.urlopen(url,timeout=90).read()
def main():
    system=platform.system();r={'platform':system,'arch':platform.machine(),'python':platform.python_version(),'runner':os.getenv('RUNNER_OS'),'image_os':os.getenv('ImageOS'),'image_version':os.getenv('ImageVersion'),'run':os.getenv('GITHUB_RUN_ID'),'commit':os.getenv('GITHUB_SHA'),'cases':{},'package_records':[]}
    out=pathlib.Path.cwd()/'df-a04-evidence';out.mkdir(exist_ok=True)
    try:
        require(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ARCH')=='X64','public_runner_required')
        require(system in ('Linux','Windows') and platform.python_version()==('3.11.9' if system=='Windows' else '3.11.14'),'unsupported_platform')
        ref=os.environ['DF_CANONICAL_COMMIT'];base='https://raw.githubusercontent.com/mthomasrn-afk/Design-Factory/'+ref+'/'
        readme=get(base+'README.md');entry='docs/DF-MESH-01-R1_A02_Distribution_Admission.md';require(entry.encode() in readme and b'Standalone provisioning (A04 verification route)' in readme and b'pip install --no-index --no-deps' in readme,'admission_not_discoverable')
        admission=get(base+entry);require(sha(admission)=='39c45fcf3266257d0ba96cf4bfb09f0fcbe2dcc4a11c0b4ccc972edc2b710668','canonical_admission_changed')
        r['discovery']={'canonical_commit':ref,'readme_sha256':sha(readme),'admission_path':entry,'admission_sha256':sha(admission),'method':'README canonical link readback, exact A02 row/digest comparisons'}
        admitted={}
        for l in admission.decode().splitlines():
            if not l.startswith('|'):continue
            cells=[x.strip() for x in l.strip('|').split('|')]
            if len(cells)!=6 or cells[1]!=system or not cells[3].isdigit():continue
            admitted[cells[2].strip(chr(96))]={'product':cells[0],'bytes':int(cells[3]),'sha256':cells[4].strip(chr(96)),'route':cells[5]}
        require(len(admitted)==5,'admitted_row_count')
        r['admitted_rows']=admitted
        with tempfile.TemporaryDirectory(prefix='df_a04_') as x:
            root=pathlib.Path(x);wh=root/'wheels';wh.mkdir();pref='win_amd64' if system=='Windows' else 'manylinux'
            selected=[p for p in PINS if pref in p['filename'] or p['filename'].startswith('trimesh-')]
            require(len(selected)==5,'pin_set_count')
            actual=[]
            for p in selected:
                b=get(p['upstream_url']);require(len(b)==p['bytes'] and sha(b)==p['sha256'],'publisher_pin_mismatch')
                f=wh/p['filename'];f.write_bytes(b)
                if f.name.startswith('trimesh-'):
                    code_raw=(PRIOR/'resource_projection.py').read_bytes();code=code_raw.replace(b'\r\n',b'\n');r['projection_source_checkout_sha256']=sha(code_raw);r['projection_source_normalized_sha256']=sha(code)
                    require(sha(code)=='ae9761e3fda68318a743aacac363179ff7eaca89e1fd941f70a0b1e63e1cd914','projection_source_digest')
                    old=b'i.compress_type=zipfile.ZIP_DEFLATED;i.external_attr'
                    new=b'i.create_system=3;i.compress_type=zipfile.ZIP_DEFLATED;i.external_attr'
                    require(code.count(old)==1,'projection_patch_scope')
                    mod={'__name__':'projection'};exec(compile(code.replace(old,new),'<pinned-public-projection>','exec'),mod)
                    dest=wh/'trimesh-5.2.6-1dfmeshreview-py3-none-any.whl'
                    r['projection']=mod['build'](f,dest);f.unlink();f=dest
                row=admitted.get(f.name);require(row is not None,'nonadmitted_filename')
                digest=sha(f.read_bytes());size=f.stat().st_size
                r['package_records'].append({'filename':f.name,'bytes':size,'sha256':digest,'admitted_sha256':row['sha256'],'admitted_bytes':row['bytes'],'exact':size==row['bytes'] and digest==row['sha256'],'acquisition':'public upstream exact constituent content evaluation; notice wrappers verified and retained privately, not transferred' if f.name.startswith(('trimesh-','cython-')) else 'direct pinned publisher'})
                require(size==row['bytes'] and digest==row['sha256'],'admitted_wheel_mismatch_'+f.name.split('-')[0])
                with zipfile.ZipFile(f) as z:require(z.testzip() is None,'wheel_crc')
                actual.append(f)
            e={k:v for k,v in os.environ.items() if k.upper() in ('PATH','SYSTEMROOT','WINDIR','COMSPEC','PATHEXT','SYSTEMDRIVE','HOME','USERPROFILE','TEMP','TMP','TMPDIR','LANG','LC_ALL','TZ')}
            e.update(PIP_CONFIG_FILE=os.devnull,PIP_NO_INDEX='1',PIP_NO_CACHE_DIR='1',PIP_DISABLE_PIP_VERSION_CHECK='1',PYTHONNOUSERSITE='1',PYTHONHASHSEED='0',HTTP_PROXY='http://127.0.0.1:9',HTTPS_PROXY='http://127.0.0.1:9')
            v=root/'venv';rc,_,r['venv']=run([sys.executable,'-m','venv',v],root,e);require(rc==0,'venv_failed')
            py=v/('Scripts/python.exe' if system=='Windows' else 'bin/python')
            rc,_,r['install']=run([py,'-m','pip','install','--no-index','--no-deps',*actual],root,e);require(rc==0,'install_failed')
            rc,b,r['pip_check']=run([py,'-m','pip','check'],root,e);require(rc==0,'pip_check_failed')
            rc,b,r['installed_inventory_receipt']=run([py,'-m','pip','list','--format=json'],root,e);require(rc==0,'inventory_failed')
            inventory=json.loads(b);r['installed_inventory']=[{'name':i['name'],'version':i['version']} for i in inventory]
            expected={'trimesh':'5.2.6','numpy':'2.3.5','scipy':'1.16.3','python-fcl':'0.7.0.11','cython':'3.3.2'}
            installed={i['name'].lower():i['version'] for i in inventory};require(all(installed.get(k)==val for k,val in expected.items()),'installed_versions')
            rc,b,r['first_execution']=run([py,'-B',HERE/'synthetic.py'],root,e)
            if rc!=0:
                r['synthetic_failure_lines']=[l for l in b.decode(errors='replace').splitlines() if re.fullmatch(r'(?:RuntimeError: CHECK_FAILED_[A-Za-z0-9_]+|[A-Za-z]+Error: [A-Za-z0-9_ .]{1,100})',l)][-3:]
            require(rc==0,'synthetic_first_failed')
            rc,b2,r['repeat_execution']=run([py,'-B',HERE/'synthetic.py'],root,e);require(rc==0,'synthetic_repeat_failed')
            d=json.loads(b);require(b==b2,'deterministic_reporting_mismatch');r['cases']=d['cases'];r['expected']=d['expected'];r['fixture']=d['fixture'];r['report_sha256']=sha(b);r['repeat_byte_identical']=True;r['versions']=d['versions']
        r['cleanup_verified']=not root.exists();require(r['cleanup_verified'],'cleanup_failed');r['disposition']='PASS_EXACT_CONTENT_NATIVE_STANDALONE'
    except Exception as exc:
        r['error_class']=type(exc).__name__;r['bounded_error']=str(exc) if isinstance(exc,RuntimeError) and re.fullmatch(r'[A-Za-z0-9_]+',str(exc)) else None
        r['disposition']='FAIL_OR_BLOCKED';r['cleanup_verified']=not root.exists() if 'root' in locals() else None
    (out/'receipt.json').write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
    print('A04:',r['disposition'],r.get('bounded_error'),flush=True)
    return 0 if r['disposition'].startswith('PASS') else 1
if __name__=='__main__':sys.exit(main())
