# SPDX-License-Identifier: MIT
"""Pinned direct-acquisition and synthetic evaluation. Outputs only sanitized evidence."""
import argparse, hashlib, json, os, platform, pathlib, re, shutil, stat, struct, subprocess, sys, tarfile, tempfile, time, urllib.request, zipfile
from urllib.parse import urlparse, unquote
from fixtures import create
HERE=pathlib.Path(__file__).resolve().parent
PINS=json.loads((HERE/'pins.json').read_text())
def sha(p):
    h=hashlib.sha256()
    with pathlib.Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def require(ok,msg):
    if not ok: raise RuntimeError(msg)
def status(code,findings=False,partial=False,valid=True,unsupported=False):
    if unsupported:return 'UNSUPPORTED_INPUT'
    if not valid:return 'INVALID_OUTPUT'
    if partial:return 'PARTIAL_SCAN'
    if code:return 'SCANNER_FAILURE'
    return 'SCAN_WITH_FINDINGS' if findings else 'SCAN_SUCCESS'
def safe_extract(archive,root):
    """Validate paths, member types, collisions and size before extraction."""
    def dest(name):
        q=pathlib.PurePosixPath(name.rstrip('/'))
        require(q.parts and q.parts[0]==PINS['root'] and not q.is_absolute() and '..' not in q.parts and all(':' not in i and '\\' not in i for i in q.parts),'UNSAFE_ARCHIVE_PATH')
        return root.joinpath(*q.parts)
    seen=set();total=0
    if archive.name.endswith('.zip'):
        with zipfile.ZipFile(archive) as z:
            for m in z.infolist():
                p=dest(m.filename);key=str(p).casefold();require(key not in seen,'DUPLICATE_ARCHIVE_PATH');seen.add(key)
                require(not stat.S_ISLNK(m.external_attr>>16),'UNSAFE_ARCHIVE_LINK');total+=m.file_size
            require(total<2_000_000_000,'ARCHIVE_SIZE_LIMIT')
            for m in z.infolist():
                p=dest(m.filename)
                if m.is_dir():p.mkdir(parents=True,exist_ok=True)
                else:
                    p.parent.mkdir(parents=True,exist_ok=True)
                    with z.open(m) as i,p.open('xb') as o:shutil.copyfileobj(i,o)
    else:
        with tarfile.open(archive) as t:
            members=t.getmembers()
            for m in members:
                p=dest(m.name);key=str(p).casefold();require(key not in seen,'DUPLICATE_ARCHIVE_PATH');seen.add(key)
                require(m.isfile() or m.isdir(),'UNSAFE_ARCHIVE_MEMBER');total+=m.size
            require(total<2_000_000_000,'ARCHIVE_SIZE_LIMIT')
            for m in members:
                p=dest(m.name)
                if m.isdir():p.mkdir(parents=True,exist_ok=True)
                else:
                    p.parent.mkdir(parents=True,exist_ok=True)
                    with t.extractfile(m) as i,p.open('xb') as o:shutil.copyfileobj(i,o)
                    p.chmod(m.mode&0o777)
    return len(seen)
def acquire(root,which):
    p=PINS['assets'][which];archive=root/p['filename'];h=hashlib.sha256();size=0
    with urllib.request.urlopen(p['url'],timeout=120) as i,archive.open('xb') as o:
        require(urlparse(i.geturl()).scheme=='https','UNSAFE_DOWNLOAD_REDIRECT')
        for b in iter(lambda:i.read(1024*1024),b''):
            size+=len(b);require(size<=p['bytes'],'ACQUISITION_SIZE_MISMATCH');h.update(b);o.write(b)
    require(size==p['bytes'] and h.hexdigest()==p['sha256'],'ACQUISITION_DIGEST_MISMATCH')
    count=safe_extract(archive,root);release=root/PINS['root']
    for n,digest in p['reviewed_scripts'].items():
        q=root/n;require(q.is_file() and sha(q)==digest,'REVIEWED_INPUT_MISMATCH')
    archive.unlink()
    return release,{'sha256':p['sha256'],'bytes':size,'members':count,'script_and_bootstrap_pins':len(p['reviewed_scripts'])}
def env_for(root):
    allow={'PATH','SYSTEMROOT','WINDIR','COMSPEC','PATHEXT','SYSTEMDRIVE','PROCESSOR_ARCHITECTURE','NUMBER_OF_PROCESSORS','LANG','LC_ALL','TZ'}
    e={k:v for k,v in os.environ.items() if k.upper() in allow}
    home=root/'home';home.mkdir(exist_ok=True)
    tmp=root/'tmp';tmp.mkdir(exist_ok=True)
    e.update({'HOME':str(home),'USERPROFILE':str(home),'APPDATA':str(home),'LOCALAPPDATA':str(home),'TEMP':str(tmp),'TMP':str(tmp),'TMPDIR':str(tmp),
              'XDG_CACHE_HOME':str(home/'cache'),'PIP_CONFIG_FILE':os.devnull,'PIP_NO_INDEX':'1','PIP_DISABLE_PIP_VERSION_CHECK':'1','PIP_NO_CACHE_DIR':'1',
              'PYTHONNOUSERSITE':'1','PYTHONDONTWRITEBYTECODE':'1','HTTP_PROXY':'http://127.0.0.1:9','HTTPS_PROXY':'http://127.0.0.1:9','ALL_PROXY':'http://127.0.0.1:9','NO_PROXY':''})
    return e
def safe_error(data):
    # Extract only error classes / missing dependency tokens, never raw upstream output.
    text=data.decode('utf-8','replace')
    rows=[]
    for line in text.splitlines():
        m=re.search(r'(?:No matching distribution found for|Could not find a version that satisfies the requirement)\s+([A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?)',line)
        if m:rows.append('missing_dependency:'+m.group(1))
        m=re.search(r'\b([A-Za-z]+(?:Error|Exception)):',line)
        if m:rows.append(m.group(1))
        if 'No such option' in line:rows.append('UNSUPPORTED_CLI_OPTION')
        if 'Permission denied' in line:rows.append('PERMISSION_DENIED')
    return sorted(set(rows))[:15]
def run(cmd,cwd,env,receipts,name,prefix=(),timeout=300):
    start=time.monotonic()
    try:
        p=subprocess.run([*prefix,*map(str,cmd)],cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
        data=p.stdout or b'';receipt={'stage':name,'exit':p.returncode,'seconds':round(time.monotonic()-start,2),'output_bytes':len(data),'output_sha256':hashlib.sha256(data).hexdigest(),'diagnostics':safe_error(data)}
        receipts.append(receipt);return p.returncode,data
    except subprocess.TimeoutExpired as exc:
        data=exc.stdout or b'';receipts.append({'stage':name,'exit':None,'status':'TIMEOUT','seconds':round(time.monotonic()-start,2),'output_sha256':hashlib.sha256(data).hexdigest()});return 124,data
def normalize(d):
    files=[]
    for x in d['files']:
        if x.get('type')!='file':continue
        # All paths must be relative synthetic fixture paths; no absolute host locations.
        p=x.get('path','').replace('\\','/');require(not p.startswith('/') and ':' not in p and '..' not in p.split('/'),'INVALID_OUTPUT_PATH')
        row={'path':p,'license':x.get('detected_license_expression_spdx') or x.get('detected_license_expression'),
             'copyrights':sorted(str(c.get('copyright','')) for c in x.get('copyrights',[]) if isinstance(c,dict)),
             'holders':sorted(str(c.get('holder','')) for c in x.get('holders',[]) if isinstance(c,dict)),
             'scan_errors_count':len(x.get('scan_errors') or [])}
        files.append(row)
    packages=[]
    for p in d.get('packages',[]):
        packages.append({k:p.get(k) for k in ('type','name','version','declared_license_expression_spdx','declared_license_expression')})
    deps=[{'purl':x.get('purl'),'extracted_requirement':x.get('extracted_requirement'),'scope':x.get('scope'),'is_runtime':x.get('is_runtime'),'is_optional':x.get('is_optional')} for x in d.get('dependencies',[])]
    return {'files':sorted(files,key=lambda a:a['path']),'packages':sorted(packages,key=lambda a:json.dumps(a,sort_keys=True)),'dependencies':sorted(deps,key=lambda a:json.dumps(a,sort_keys=True))}
def grade(norm,oracle):
    filemap={r['path']:r for r in norm['files']}
    def lookup(s):
        rows=[v for k,v in filemap.items() if k==s or k.endswith('/'+s)]
        return rows[0] if len(rows)==1 else {}
    def l(x):return re.sub(r'[()]|\s+','',x or '').lower()
    checks={}
    for path,expected in oracle['licenses'].items():
        got=lookup(path).get('license')
        # SPDX alternatives are equivalent under order reversal only.
        equivalent=l(got)==l(expected) or (expected=='MIT OR Apache-2.0' and l(got)==l('Apache-2.0 OR MIT'))
        checks['license:'+path]={'pass':equivalent,'expected':expected,'actual':got if isinstance(got,str) and len(got)<120 else None}
    checks['no_declaration']={'pass':bool(lookup(oracle['negative'])) and lookup(oracle['negative']).get('license') in (None,''),'observed':lookup(oracle['negative']).get('license')}
    text=' '.join(lookup(oracle['copyright_multi']).get('copyrights',[])+lookup(oracle['copyright_multi']).get('holders',[]))
    checks['copyright_multiple']={'pass':all(n in text for n in ('Synthetic Orchard Laboratory','Synthetic River Laboratory'))}
    for name,ver in oracle['packages'].items():
        checks['package:'+name]={'pass':any(x.get('name')==name and x.get('version')==ver for x in norm['packages'])}
    for name in oracle['dependency_names']:
        checks['declared_dependency:'+name]={'pass':any(name in str(x.get('purl','')) for x in norm['dependencies'])}
    for name in oracle['archive_members']:
        checks['archive:'+name]={'pass':any(x['path'].endswith('/'+name) for x in norm['files'])}
    checks['native_metadata_presence']={'pass':all(bool(lookup(m)) for m in oracle['native_metadata']),'boundary':'File inventory only. Native binary package parser not inferred.'}
    checks['malformed_metadata']={'pass':not any(x.get('name')=='synthetic-broken' for x in norm['packages']) and bool(lookup(oracle['malformed'])),'boundary':'No fabricated package; error reporting assessed separately.'}
    return checks
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--output',required=True);args=ap.parse_args()
    out=pathlib.Path(args.output).resolve();require(not out.exists(),'OUTPUT_EXISTS')
    which={'Windows':'windows','Linux':'linux'}.get(platform.system())
    ev={'version':PINS['version'],'platform':which,'python':platform.python_version(),'arch':platform.machine(),'receipts':[],'checks':{},'disposition':'BLOCKED','phase':'preflight'}
    try:
        require(which and struct.calcsize('P')==8 and platform.machine().lower() in ('amd64','x86_64'),'UNSUPPORTED_PLATFORM')
        require(platform.python_version()==PINS['python'],'PYTHON_PIN_MISMATCH')
        with tempfile.TemporaryDirectory(prefix='sc_eval_') as temp:
            root=pathlib.Path(temp);env=env_for(root)
            # OS network namespace only on Linux; never run product as root.
            prefix=[]
            if which=='linux' and shutil.which('sudo') and shutil.which('unshare'):
                probe=['sudo','-n','unshare','--net','--setuid',str(os.getuid()),'--setgid',str(os.getgid()),'--',sys.executable]
                test=subprocess.run(probe+['-c',"import os,socket; assert os.getuid()!=0; assert len(socket.if_nameindex())==1; print('isolated')"],capture_output=True,timeout=15)
                if test.returncode==0:
                    prefix=probe[:-1]+['/usr/bin/env','-i']+[f'{k}={v}' for k,v in sorted(env.items())]
            ev['network_boundary']='LINUX_NETWORK_NAMESPACE' if prefix else 'PIP_NO_INDEX_AND_PROXY_ONLY; NETWORK_ISOLATION_NOT_PROVEN'
            ev['phase']='acquisition';release,ev['acquisition']=acquire(root,which)
            ev['phase']='installation';venv=root/'venv';receipts=ev['receipts']
            # Verify and use the upstream bundled bootstrap, not configure.bat's stale commoncode build path.
            pyz=release/'etc/thirdparty/virtualenv.pyz'
            code,_=run([sys.executable,pyz,'--pip','embed','--setuptools','embed','--seeder','pip','--never-download','--no-periodic-update','--no-vcs-ignore',venv],release,env,receipts,'virtualenv',prefix)
            require(code==0,'VIRTUALENV_FAILURE')
            scripts=venv/('Scripts' if which=='windows' else 'bin')
            vp=scripts/('python.exe' if which=='windows' else 'python')
            rootwheel=list(release.glob('scancode_toolkit-33.0.0-*.whl'));require(len(rootwheel)==1,'ROOT_WHEEL_IDENTITY')
            report=root/'install.json'
            code,_=run([vp,'-m','pip','install','--no-index','--only-binary=:all:','--find-links',release/'thirdparty','--report',report,str(rootwheel[0])+'[full]'],release,env,receipts,'offline_pip_install',prefix)
            require(code==0 and report.is_file(),'INSTALL_FAILURE')
            install=json.loads(report.read_text(encoding='utf-8'));rows=[]
            for a in install.get('install',[]):
                d=a['download_info'];url=urlparse(d['url']);require(url.scheme=='file','UNEXPECTED_DEPENDENCY_ACQUISITION')
                path=pathlib.Path(urllib.request.url2pathname(unquote(url.path)))
                if which=='windows' and url.netloc:path=pathlib.Path('//'+url.netloc+str(path))
                path=path.resolve();require(path.is_relative_to(release.resolve()) and path.suffix=='.whl','UNEXPECTED_DEPENDENCY_LOCATION')
                actual=sha(path);declared=d.get('archive_info',{}).get('hashes',{}).get('sha256');require(declared==actual,'DEPENDENCY_DIGEST_MISMATCH')
                rows.append({'name':a['metadata']['name'],'version':a['metadata']['version'],'wheel':path.name,'sha256':actual})
            ev['installed_wheels']=sorted(rows,key=lambda x:x['name'].lower())
            code,_=run([vp,'-m','pip','check'],release,env,receipts,'pip_check',prefix);require(code==0,'DEPENDENCY_CHECK_FAILURE')
            train=scripts/('scancode-train-gibberish-model.exe' if which=='windows' else 'scancode-train-gibberish-model')
            code,_=run([train],release,env,receipts,'gibberish_model',prefix);require(code==0,'MODEL_SETUP_FAILURE')
            scan=scripts/('scancode.exe' if which=='windows' else 'scancode')
            extract=scripts/('extractcode.exe' if which=='windows' else 'extractcode')
            code,data=run([scan,'--version'],release,env,receipts,'version',prefix);require(code==0 and b'33.0.0' in data,'VERSION_FAILURE')
            code,data=run([scan,'--help'],release,env,receipts,'help',prefix);require(code==0,'HELP_FAILURE')
            ev['supported_outputs']={x:x.encode() in data for x in ('--json','--spdx-tv','--spdx-rdf','--cyclonedx','--cyclonedx-xml','--strip-root')}
            ev['phase']='qualification';fixture=root/'fixture';oracle=create(fixture)
            ev['fixture_identity']=oracle['input_sha256']
            # Separate valid and invalid extraction to make negative outcome observable.
            code,_=run([extract,fixture/'archives'],release,env,receipts,'extract_valid',prefix)
            ev['checks']['extract_exit']={'pass':code==0}
            badcode,_=run([extract,fixture/'malformed'/'bad.zip'],release,env,receipts,'extract_malformed',prefix)
            bad=fixture/'malformed'/'bad.zip'
            invalid_zip=not zipfile.is_zipfile(bad)
            extracted=list(bad.parent.glob('bad.zip-extract*'))
            extracted_files=sum(1 for p in extracted for q in ([p] if p.is_file() else p.rglob('*')) if q.is_file())
            ev['checks']['malformed_archive']={'pass':invalid_zip and extracted_files==0,'upstream_exit':badcode,'extracted_files':extracted_files,'adapter_classification':'UNSUPPORTED_INPUT' if invalid_zip else 'UNEXPECTED_VALID_ARCHIVE','boundary':'Upstream can return zero without extraction. Adapter independently identifies invalid ZIP; zero is not interpreted as successful extraction.'}
            # No output of input-adjacent files outside the owned fixture directory.
            ev['checks']['extract_sentinel']={'pass':all((fixture/k).is_file() and sha(fixture/k)==v for k,v in oracle['input_sha256'].items())}
            reports=[];semantic=[]
            for i in (1,2):
                target=root/f'scan{i}.json'
                cmd=[scan,'--license','--copyright','--package','--info','--processes','1','--json',target]
                if ev['supported_outputs']['--strip-root']:cmd.append('--strip-root')
                if i==1:
                    if ev['supported_outputs']['--spdx-tv']:cmd.extend(['--spdx-tv',root/'report.spdx'])
                    if ev['supported_outputs']['--cyclonedx']:cmd.extend(['--cyclonedx',root/'report.cdx.json'])
                cmd.append(fixture)
                cr,_=run(cmd,release,env,receipts,f'scan_{i}',prefix)
                try:
                    data=json.loads(target.read_text(encoding='utf-8'))
                    require(isinstance(data.get('files'),list) and isinstance(data.get('headers'),list),'INVALID_OUTPUT_SHAPE')
                    norm=normalize(data);semantic.append(norm)
                    errors=sum(x['scan_errors_count'] for x in norm['files'])
                    reports.append({'status':status(cr,any(x['license'] or x['copyrights'] for x in norm['files']),bool(errors)),'exit':cr,'sha256':sha(target),'files':len(norm['files']),'packages':len(norm['packages']),'dependencies':len(norm['dependencies']),'file_errors':errors,'header_count':len(data['headers'])})
                except (OSError,ValueError,RuntimeError,KeyError):
                    reports.append({'status':status(cr,valid=False),'exit':cr});break
            ev['scan_reports']=reports
            if semantic:
                ev['checks'].update(grade(semantic[0],oracle))
                ev['observed_packages']=[{k:x.get(k) for k in ('type','name','version')} for x in semantic[0]['packages'] if x.get('name') and 'synthetic' in x['name']]
                ev['observed_dependencies']=[x for x in semantic[0]['dependencies'] if 'synthetic' in str(x.get('purl',''))]
                ev['semantic_sha256']=hashlib.sha256(json.dumps(semantic[0],sort_keys=True,separators=(',',':')).encode()).hexdigest()
            ev['checks']['repeatability']={'pass':len(semantic)==2 and semantic[0]==semantic[1],'scope':'sorted normalized file license/copyright/holder, package and declared dependency fields; not raw byte identity'}
            spdx=root/'report.spdx';cdx=root/'report.cdx.json'
            if spdx.is_file():
                code,validator_data=run([vp,HERE/'validate_spdx.py',spdx],release,env,receipts,'spdx_validation',prefix)
                spdx_text=spdx.read_text(encoding='utf-8',errors='replace')
                version_match=re.search(r'^SPDXVersion:\s*(SPDX-[0-9.]+)\s*$',spdx_text,re.M)
                ev['checks']['spdx']={'pass':code==0,'sha256':sha(spdx),'spdx_version':version_match.group(1) if version_match else None,'validation':'installed pinned spdx-tools parser and validator','validator_diagnostics':next((json.loads(line.split('SPDX_VALIDATOR=',1)[1]) for line in validator_data.decode('utf-8','replace').splitlines() if line.startswith('SPDX_VALIDATOR=')),{}),'structural_fields':{k:bool(re.search(r'^'+re.escape(k)+r':',spdx_text,re.M)) for k in ['SPDXVersion','DataLicense','SPDXID','DocumentName','DocumentNamespace','PackageName','FileName']}}
            else:ev['checks']['spdx']={'pass':False,'reason':'not generated or option unsupported'}
            if cdx.is_file():
                try:
                    b=json.loads(cdx.read_text());ok=b.get('bomFormat')=='CycloneDX' and isinstance(b.get('specVersion'),str) and isinstance(b.get('components'),list)
                    ev['checks']['cyclonedx']={'pass':ok,'sha256':sha(cdx),'spec_version':b.get('specVersion'),'validation':'structural fields only; full external schema not verified'}
                except ValueError:ev['checks']['cyclonedx']={'pass':False,'reason':'invalid JSON'}
            else:ev['checks']['cyclonedx']={'pass':False,'reason':'not generated or option unsupported'}
            # Recovery & error-classification controls without scanner payload disclosure.
            ev['checks']['classification_controls']={'pass':status(0)== 'SCAN_SUCCESS' and status(0,True)=='SCAN_WITH_FINDINGS' and status(1,partial=True)=='PARTIAL_SCAN' and status(1)=='SCANNER_FAILURE' and status(0,valid=False)=='INVALID_OUTPUT' and status(0,unsupported=True)=='UNSUPPORTED_INPUT'}
            ev['disposition']='PASS_BOUNDED' if all(x.get('pass') for x in ev['checks'].values()) else 'BLOCKED'
            ev['phase']='completed'
        ev['cleanup_verified']=not root.exists()
    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as exc:
        msg=str(exc)
        ev['failure_class']=msg if re.fullmatch(r'[A-Z_]{5,80}',msg) else type(exc).__name__
        if ev['phase']=='acquisition':ev['classification']='ACQUISITION_FAILURE'
        if 'root' in locals():ev['cleanup_verified']=not root.exists()
    out.write_text(json.dumps(ev,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    # Sanitized evidence only: no raw reports, upstream payload, dataset, or credentials.
    print('SC_EVAL_RECEIPT='+json.dumps(ev,sort_keys=True,separators=(',',':')))
    return 0 if ev['disposition']=='PASS_BOUNDED' else 1
if __name__=='__main__':sys.exit(main())
