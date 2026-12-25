# SPDX-License-Identifier: MIT
"""Pinned direct-acquisition and synthetic evaluation. Outputs only sanitized evidence."""
import argparse, hashlib, json, os, platform, pathlib, re, shutil, stat, struct, subprocess, sys, tarfile, tempfile, time, urllib.request, zipfile
from urllib.parse import urlparse, unquote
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

def setup(root,ev):
    which=ev["platform"];env=env_for(root)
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
    require(ev['installed_wheels']==json.loads((HERE/'installed_pins.json').read_text())[which],'INSTALLED_DEPENDENCY_PIN_MISMATCH')
    code,_=run([vp,'-m','pip','check'],release,env,receipts,'pip_check',prefix);require(code==0,'DEPENDENCY_CHECK_FAILURE')
    train=scripts/('scancode-train-gibberish-model.exe' if which=='windows' else 'scancode-train-gibberish-model')
    code,_=run([train],release,env,receipts,'gibberish_model',prefix);require(code==0,'MODEL_SETUP_FAILURE')
    scan=scripts/('scancode.exe' if which=='windows' else 'scancode')
    extract=scripts/('extractcode.exe' if which=='windows' else 'extractcode')
    code,data=run([scan,'--version'],release,env,receipts,'version',prefix);require(code==0 and b'33.0.0' in data,'VERSION_FAILURE')
    code,data=run([scan,'--help'],release,env,receipts,'help',prefix);require(code==0,'HELP_FAILURE')
    ev['supported_outputs']={x:x.encode() in data for x in ('--json','--spdx-tv','--spdx-rdf','--cyclonedx','--cyclonedx-xml','--strip-root')}
    return release,env,prefix,vp,scan,extract

def validator_assets(root):
    pins=json.loads((HERE/'schema_pins.json').read_text());dest=root/'schema_inputs';dest.mkdir()
    for row in [*(x for x in pins['schema_files'] if x['name']!='LICENSE'),pins['validator']]:
        p=dest/row['name']
        for attempt in range(3):
            try:
                req=urllib.request.Request(row['url'],headers={'User-Agent':'Pinned-ScanCode-Schema-Validation/1'})
                with urllib.request.urlopen(req,timeout=40) as response:
                    b=response.read(row['bytes']+1)
                break
            except urllib.error.HTTPError as exc:
                if exc.code not in (403,429,500,502,503,504) or attempt==2:raise RuntimeError('SCHEMA_HTTP_'+str(exc.code)) from None
                time.sleep(2*(attempt+1))
            except urllib.error.URLError:
                if attempt==2:raise RuntimeError('SCHEMA_NETWORK_FAILURE') from None
                time.sleep(2*(attempt+1))
        require(len(b)==row['bytes'] and hashlib.sha256(b).hexdigest()==row['sha256'],'VALIDATOR_INPUT_PIN_MISMATCH')
        p.write_bytes(b)
    return dest

def classification(code,report,unsupported=False,malformed=False):
    if malformed:return 'MALFORMED_INPUT'
    if unsupported:return 'UNSUPPORTED_INPUT'
    if code and report is None:return 'SCANNER_FAILURE'
    if not isinstance(report,dict) or not isinstance(report.get('files'),list) or not isinstance(report.get('headers'),list) or not report['headers']:
        return 'INVALID_OUTPUT'
    if any(not isinstance(f,dict) or not isinstance(f.get('path'),str) for f in report['files']):return 'INVALID_OUTPUT'
    if code or any(h.get('errors') for h in report['headers']) or any(f.get('scan_errors') for f in report['files']):
        return 'PARTIAL_SCAN'
    if report.get('packages') or report.get('dependencies') or any(f.get('detected_license_expression') or f.get('detected_license_expression_spdx') or f.get('copyrights') for f in report['files']):
        return 'SCAN_WITH_FINDINGS'
    return 'SCAN_SUCCESS'
