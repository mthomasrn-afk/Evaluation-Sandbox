"""Public-only, native qualification witness using exact published products."""
import hashlib, io, json, os, pathlib, re, shutil, subprocess, sys, urllib.request, zipfile
P=pathlib.Path
R=P.cwd()
T=P(os.environ['RUNNER_TEMP'])/'sf-w01-p01'
BASE='https://raw.githubusercontent.com/mthomasrn-afk/Software-Factory/1030d1cb5ffa47df6e3fb9384c240c753c7d6138/'
PINS=json.loads((R/'pins.json').read_bytes())
UVURL='https://github.com/astral-sh/uv/releases/download/0.12.23/uv-x86_64-pc-windows-msvc.zip'
UVSHA='75d05de6762778c31ee183398de7dd15093fad0ed90b1f236d8205ea5ec00c90'
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
def lines(obj):return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()
def canonical(obj):return (json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()
def jread(p):return json.loads(p.read_bytes())
def jwrite(p,a):p.write_bytes(lines(a))
def obs(label,obj):print('W01',label,json.dumps(obj,sort_keys=True),flush=True)
def get(url,h,limit):
    with urllib.request.urlopen(url,timeout=30) as f:b=f.read(limit+1)
    if len(b)>limit or sha(b)!=h:raise ValueError('download identity '+url)
    return b
def acquire(k):
    n,h=PINS[k]; p=R/n
    if not p.exists():p.write_bytes(get(BASE+n,h,8<<20))
    if digest(p)!=h:raise ValueError('archive pin '+k)
    return p
def unpack(k,dest):
    p=acquire(k)
    with zipfile.ZipFile(p) as z:
        ns=z.namelist()
        assert len({x.casefold() for x in ns})==len(ns) and z.testzip() is None
        mans=[n for n in ns if n.endswith('/MANIFEST.json') and len(n.split('/'))==2]
        if k=='EP' and not mans:
            entry,=[n for n in ns if n.endswith('/proj0072.py') and len(n.split('/'))==2];root=entry.split('/')[0]
        else:
            man,=mans;root=man.split('/')[0]
        for n in ns:
            if (n!='MANIFEST.json' and not n.startswith(root+'/')) or any(x in ('..','.','') for x in n.rstrip('/').split('/')) or ':' in n or '\\' in n:raise ValueError('member path')
        z.extractall(dest)
    return dest/root
def tree(p):
    rows=[{'path':q.relative_to(p).as_posix(),'size':q.stat().st_size,'sha256':digest(q)} for q in sorted(p.rglob('*'),key=lambda x:x.as_posix()) if q.is_file()]
    return sha(canonical(rows)),rows
def run(cmd,timeout=45,check=True):
    print('COMMAND',pathlib.Path(str(cmd[0])).name,' '.join(str(x) for x in cmd[1:])[:500],flush=True)
    r=subprocess.run(list(map(str,cmd)),capture_output=True,timeout=timeout)
    if check and r.returncode:raise RuntimeError(f'exit {r.returncode}: '+(r.stdout+r.stderr).decode(errors='replace')[-4000:])
    return r
def cmd(p,*a,check=True,timeout=60):
    # All fixture paths are owned by the disposable runner. Match the product's Windows CMD route.
    cmdline=subprocess.list2cmdline([str(p),*map(str,a)])
    return run(['cmd.exe','/d','/c',cmdline],timeout,check=check)
def setup():
    T.mkdir()
    ad=unpack('GTCIA',R/'gtcia-extract')
    ad.rename(R/'gtcia')
    acquire('DBE')
    good=jread(R/'gtcia/examples/CI_BOOTSTRAP_SPEC.w01-p01.json')
    assert good['tools'][1]['archive_sha256']==PINS['UV'][1]
    jwrite(R/'good.json',good)
    wrong=good|{'bootstrap_id':'W01-P01-STALE','tools':[good['tools'][1]|{'archive_sha256':'336545e22af589cca1f207298b2c6d396c962b68d38079f424d40bdf89415b27'}]}
    jwrite(R/'bad.json',wrong)
    epfile=T/'denied.env'; cp=run([sys.executable,'-B',R/'gtcia/bootstrap/gtcia_bootstrap.py','--spec',R/'bad.json','--workspace',R.parent,'--runner-temp',T,'--github-env',epfile],check=False)
    detail=json.loads(cp.stdout)
    assert cp.returncode==20 and detail['failure_code']=='SOURCE_ARCHIVE_HASH_MISMATCH' and not epfile.exists()
    obs('GTCIA_STALE_UV_HASH_DENIED',{'exit':cp.returncode,'failure_code':detail['failure_code'],'env_exported':False})
def uv_pyi():
    ev=P(os.environ['PROJ0072_GTCIA_EVIDENCE_ROOT'])
    boot=jread(ev/'BOOTSTRAP_RESULT.json');assert boot['disposition']=='PASS_BOOTSTRAP_VERIFIED' and len(boot['tools'])==2
    obs('GTCIA_PASS',{'disposition':boot['disposition'],'archives':{k:PINS[k][1] for k in ('DBE','UV')},'receipt_sha256':digest(ev/'BOOTSTRAP_RESULT.json')})
    uvroot=P(os.environ['PROJ0072_UV_ROOT']);dbe=P(os.environ['PROJ0072_DBE_ROOT'])
    pyiroot=unpack('PYI',T/'pyinstaller-tool')
    uv=T/'uv.exe'
    with zipfile.ZipFile(io.BytesIO(get(UVURL,UVSHA,24<<20))) as z:
        assert z.testzip() is None
        n,=[n for n in z.namelist() if P(n).name=='uv.exe']
        uv.write_bytes(z.read(n))
    wheels=T/'wheels';wheels.mkdir()
    lock_rows=jread(R/'wheels.json')
    for w in lock_rows:
        b=get(w['url'],w['sha256'],w['size']);assert len(b)==w['size']
        (wheels/w['filename']).write_bytes(b)
    ws=T/'workspace';ws.mkdir()
    project=ws/'project';project.mkdir()
    metadata='[project]\nname="w01-native-witness"\nversion="0.0.0"\nrequires-python="==3.12.*"\ndependencies=['+','.join(json.dumps(x['name']+'=='+x['version']) for x in lock_rows)+']\n'
    metadata+='\n[tool.uv]\nenvironments = ["sys_platform == \'win32\' and platform_machine == \'AMD64\'"]\n'
    (project/'pyproject.toml').write_text(metadata,encoding='ascii')
    py=P(sys.executable).resolve()
    run([uv,'lock','--offline','--no-index','--find-links',wheels,'--no-python-downloads','--no-managed-python','--python',py,'--project',project])
    cache=T/'uv-cache';cache.mkdir()
    env=project/'.venv'
    lock=project/'uv.lock';assert lock.is_file()
    orig={n:digest(project/n) for n in ['uv.lock','pyproject.toml']}
    req={'schema':'proj0072.uv-python-build-request.v1','request_id':'W01-FROZEN-001','operation':'SYNC_FROZEN','project_root':str(project),'uv':{'path':str(uv),'sha256':digest(uv),'version':'0.12.23'},'python':{'path':str(py),'sha256':digest(py),'version':'.'.join(map(str,sys.version_info[:3]))},'environment_path':str(env),'uv_lock_sha256':orig['uv.lock'],'input_bindings':[{'path':n,'kind':'file','sha256':h} for n,h in orig.items()],'wheelhouses':[{'path':str(wheels),'tree_sha256':tree(wheels)[0],'writable':False}],'cache':{'path':str(cache),'tree_sha256':tree(cache)[0],'writable':True},'expected_failure_exit_codes':[],'bounds':{'timeout_seconds':45,'max_output_bytes':262144,'max_snapshot_files':5000,'max_snapshot_bytes':536870912}}
    reqp=T/'uv.json';jwrite(reqp,req);uve=ws/'uv-evidence'
    out=cmd(uvroot/'RUN_UV_PYTHON_BUILD.cmd','--request',reqp,'--output-dir',uve,'--dbe-root',dbe,check=False)
    uvp=uve/'UV_BUILD_RESULT.json';r=jread(uvp)
    obs('UV_RESULT',{'exit':out.returncode,'disposition':r['objective_disposition'],'reason':r['reason'],'receipt_sha256':digest(uvp),'uv_exe_sha256':digest(uv),'lock_sha256':orig['uv.lock'],'python_sha256':digest(py),'parent_dbe':r.get('parent_dbe',{}).get('package_sha256')})
    if out.returncode!=0 or r['objective_disposition']!='PASS_PRODUCT_NATIVE':
        logs=[p for p in (uve/'DBE_EVIDENCE').rglob('*') if p.is_file() and ('stderr' in p.name.lower() or p.name=='BUILD_RESULT.json')]
        for p in logs:print(p.name,p.read_bytes()[-6500:].decode(errors='replace'),flush=True)
        raise RuntimeError('uv did not pass')
    assert {n:digest(project/n) for n in orig}==orig
    source=ws/'source';source.mkdir()
    shutil.copyfile(pyiroot/'qualification_fixture/app.py',source/'app.py')
    (source/'assets').mkdir();shutil.copyfile(pyiroot/'qualification_fixture/assets/message.txt',source/'assets/message.txt')
    packaging=ws/'packaging';packaging.mkdir()
    spec=ws/'spec.json'
    jwrite(spec,{'schema':'proj0072.pyinstaller-packaging-spec.v1','spec_id':'W01-PYI','name':'fixture_app','entry_script':'app.py','mode':'ONEFILE','console':True,'data':[{'source':'assets/message.txt','dest':'assets'}],'hidden_imports':[]})
    pyrel='Scripts/python.exe';distrel='Lib/site-packages/pyinstaller-6.22.3.dist-info/METADATA'
    with zipfile.ZipFile(wheels/lock_rows[0]['filename']) as z:
        expected_meta=sha(z.read('pyinstaller-6.22.3.dist-info/METADATA'))
    assert digest(env/distrel)==expected_meta
    env_id=tree(env)[0];source_id=tree(source)[0]
    pr={'schema':'proj0072.pyinstaller-windows-packaging-request.v1','request_id':'W01-PYI','workspace_root':str(ws),'source_root':str(source),'source_tree_sha256':source_id,'packaging_spec':{'path':str(spec),'sha256':digest(spec)},'packaging_root':str(packaging),'uv_result':{'path':str(uvp),'sha256':digest(uvp),'expected_operation':'SYNC_FROZEN'},'environment':{'path':str(env),'tree_sha256':env_id,'python_relative_path':pyrel,'python_sha256':digest(env/pyrel)},'pyinstaller':{'version':'6.22.3','distribution_metadata_relative_path':distrel,'distribution_metadata_sha256':expected_meta},'reproducibility':{'pythonhashseed':0,'source_date_epoch':1704067200}}
    def package(k,request):
        path=T/(k+'.json');jwrite(path,request);o=T/k
        cp=cmd(pyiroot/'RUN_PYINSTALLER_WINDOWS_PACKAGING.cmd','--request',path,'--output-dir',o,'--dbe-root',dbe,timeout=100,check=False)
        pp=o/'PYINSTALLER_PACKAGING_RESULT.json';d=jread(pp)
        obs(k,{'exit':cp.returncode,'objective_disposition':d['disposition'],'reason':d['reason'],'receipt_sha256':digest(pp),'artifact_sha256':(d.get('packaged_artifact') or {}).get('sha256')})
        if cp.returncode and k=='PYI-NATIVE':
            for p in o.rglob('*'):
                if p.is_file() and ('stderr' in p.name.lower() or p.name=='BUILD_RESULT.json'):print(p.name,p.read_bytes()[-6500:].decode(errors='replace'),flush=True)
        return cp,d
    cp,r=package('PYI-NATIVE',pr)
    assert cp.returncode==0 and r['disposition']=='PASS_PRODUCT_NATIVE'
    artifact=packaging/'dist/fixture_app.exe'
    expected={'schema':'proj0072.pyinstaller-packaged-front-door-fixture-result.v1','disposition':'PASS_PRODUCT_NATIVE','message':'PROJ0072 PyInstaller fixture PASS','frozen':True}
    receipt=T/'exe-smoke.json'
    run([artifact,'--result',receipt],timeout=35)
    assert jread(receipt)==expected and artifact.read_bytes()[:2]==b'MZ' and digest(artifact)==r['packaged_artifact']['sha256']
    assert tree(env)[0]==env_id and tree(source)[0]==source_id
    obs('PYI_SMOKE',{'exit':0,'artifact_sha256':digest(artifact),'fixture_result_sha256':digest(receipt),'observed':jread(receipt),'source_preserved':True,'environment_preserved':True})
def qtd():
    q=unpack('QTD',T/'qtd'); ep=unpack('EP',T/'entry')
    for k in ('FI','PPBG'):shutil.copyfile(acquire(k),ep.parent/PINS[k][0])
    a=acquire('BPP')
    with zipfile.ZipFile(a) as z:
        r=z.namelist()[0].split('/')[0];oracle={n.split('/',1)[1]:sha(z.read(n)) for n in z.namelist() if not n.endswith('/')}
    tooling=T/'deployed';tooling.mkdir()
    d={'schema_version':'proj0072.qualified-tool-deployment.v1','deployment_id':'W01-WINDOWS-SCRATCH','project':'SYNTHETIC','tooling_root':str(tooling),'plan_only':False,'failure_action':'rollback_new','artifacts':[{'id':'build-provenance','version':'0.1.1','archive_path':str(a),'sha256':digest(a),'destination':'baseline','payload_root':r,'archive_qualification_required':True}],'validators':[{'id':'version','artifact_id':'build-provenance','kind':'cmd','executable':'RUN_BUILD_PROVENANCE.cmd','args':['--version'],'expected_exit_codes':[0]}]}
    src=T/'qtd.json';jwrite(src,d)
    for phase in ('fresh',):
        o=T/('qtd-'+phase)
        cp=cmd(q/'RUN_QUALIFIED_TOOL_DEPLOYMENT.cmd','--declaration',src,'--output-root',o,'--archive-qualification-zip',acquire('AQ'),'--entrypoint-root',ep,check=False)
        d=jread(o/'QUALIFIED_TOOL_DEPLOYMENT_RESULT.json')
        dest=tooling/'baseline';actual={p.relative_to(dest).as_posix():digest(p) for p in dest.rglob('*') if p.is_file()}
        obs('QTD_'+phase,{'exit':cp.returncode,'disposition':d['objective_disposition'],'reason':d.get('reasons'),'files':len(actual),'matches':oracle==actual})
        if cp.returncode:print(cp.stderr.decode(errors='replace')[-3500:],flush=True)
        assert cp.returncode==0 and actual==oracle
    deployed=tooling/'baseline'
    # Independently create real synthetic source/blob and artifact digests.
    repo=T/'bpp-repo';repo.mkdir()
    def git(*argv): return run(['git','-C',repo,*argv]).stdout.decode().strip()
    git('init','-q','-b','main')
    (repo/'build.py').write_bytes(b"import sys,zipfile\nwith zipfile.ZipFile(sys.argv[1], 'w') as z: z.writestr(zipfile.ZipInfo('result.txt'), b'verified synthetic bytes\\n')\n")
    git('add','build.py')
    git('-c','user.name=Synthetic','-c','user.email=fixture@example.invalid','commit','-qm','Synthetic witness')
    art=T/'witness.zip';run([sys.executable,'-B',repo/'build.py',art])
    with zipfile.ZipFile(art) as z:assert z.read('result.txt')==b'verified synthetic bytes\n'
    head=git('rev-parse','HEAD')
    proof=T/'witness-proof.json';jwrite(proof,{'actual_exit':0,'artifact_sha256':digest(art),'source_commit':head})
    row=lambda n:{'id':n,'path':str(proof),'expected_sha256':digest(proof)}
    req={'schema_version':'proj0072.build-provenance-declaration.v1','request_id':'W01-P01-PROVENANCE','project':'SYNTHETIC','repo_root':str(repo),'claim_boundary':'Synthetic independent artifact identity; no production authority','source':{'repository_id':'local/synthetic','ref':'HEAD','expected_commit_oid':head,'producing_files':[{'path':'build.py','expected_blob_oid':git('rev-parse','HEAD:build.py')}],'historical_or_superseded':[]},'parent':{'applicable':False,'reason':'Synthetic independent ZIP'},'inputs':[],'toolchain':[{'expected_version_contains':'git version','id':'git','kind':'resolved_tool','tool':'git'}],'workflow':{'kind':'local','workflow_id':'bounded-synthetic','run_id':'synthetic-001','source_commit_oid':head,'artifact_sha256':digest(art),'evidence':[row('execution')]},'artifact':{'path':str(art),'expected_sha256':digest(art)},'qualification_evidence':[row('synthetic-execution')]}
    rq=T/'provenance.json';jwrite(rq,req)
    out=T/'producer-result'; proc=cmd(deployed/'RUN_BUILD_PROVENANCE.cmd','--declaration',rq,'--entrypoint-root',ep,'--output-root',out,check=False)
    e=jread(out/'BUILD_PROVENANCE_RESULT.json')
    parent=jread(next(out.rglob('pilot/TOOL_PROVENANCE.json')))
    obs('BPP_NATIVE',{'exit':proc.returncode,'disposition':e['objective_disposition'],'reasons':e.get('reasons',e.get('errors')),'producer_version':e.get('entrypoint',{}).get('version'),'actual_entrypoint_version':parent.get('entry_point_version'),'module_sha256':parent.get('entry_point_module_sha256'),'artifact_sha256':digest(art)})
    assert proc.returncode==0 and e['objective_disposition']=='PROVENANCE_CHAIN_COMPLETE'
    assert e['entrypoint']['version']==parent['entry_point_version']=='0.4.3'
    assert parent['entry_point_module_sha256']==digest(ep/'proj0072.py')
if __name__=='__main__':{'setup':setup,'uv-pyi':uv_pyi,'qtd':qtd}[sys.argv[1]]()
