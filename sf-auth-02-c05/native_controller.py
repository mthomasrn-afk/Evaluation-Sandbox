"""Hosted native Windows route. Fixed public profiles only."""
import base64, json, os, pathlib, socket, subprocess, sys, tempfile
from controller import PROFILES,enc,save,sha
import cp11_runner
P=pathlib.Path
def request(env,req,exercise=False):
    with tempfile.TemporaryDirectory(dir=env) as scratch, socket.socket() as witness:
        root=P(scratch); work=root/'work'; work.mkdir()
        sentinel=root/'outside.txt';sentinel.write_bytes(b'untouched')
        witness.bind(('127.0.0.1',0));witness.listen(1)
        with socket.create_connection(witness.getsockname(),timeout=2) as baseline:
            c,_=witness.accept();c.close()
        ip=socket.getaddrinfo('pypi.org',443,socket.AF_INET,socket.SOCK_STREAM)[0][4][0]
        with socket.create_connection((ip,443),timeout=4):pass
        def scope(path):
            if path.resolve(strict=True)!=path or path.lstat().st_file_attributes&0x400:raise ValueError('untrusted native case root')
            st=path.lstat()
            return [st.st_dev,st.st_ino]
        (work/'input.json').write_bytes(enc({'request':req,'probe_port':witness.getsockname()[1],'public_ip':ip,'exercise':exercise,'work_identity':scope(work),'runtime_identity':scope(env/'runtime')}))
        cp=subprocess.run([str(env/'NativeLaunch.exe'),str(env/'runtime'),str(work),str(sentinel)],capture_output=True,timeout=45)
        if sentinel.read_bytes()!=b'untouched' or (env/'runtime'/'mutate-probe').exists():raise RuntimeError('isolation sentinel changed')
        result=work/'result.json';err=work/'error.txt'
        if result.exists() and (result.is_symlink() or result.is_junction() or result.stat().st_size>2<<20):
            raise RuntimeError('unsafe result')
        if cp.returncode and result.exists():raise RuntimeError('failed child left successful result')
        if cp.stdout: print(cp.stdout.decode(errors='replace').strip(),flush=True)
        o=result.read_bytes() if result.exists() else b''
        e=err.read_bytes()[:65536] if err.is_file() and not err.is_symlink() else b''
        if b'PROFILE_CLEANUP_INCOMPLETE' in cp.stderr:raise RuntimeError('AppContainer cleanup not verified')
        return subprocess.CompletedProcess(cp.args,cp.returncode,o,e+cp.stderr)
def render(env,profile,dest,recipe=None,wrong=False):
    row=PROFILES[profile];req={'profile':profile,'answers':{} if wrong else row['answers']}
    if recipe is not None:req['recipe']=recipe
    r=request(env,req,exercise=profile.startswith('cp09-'))
    if r.returncode:raise RuntimeError('child '+str(r.returncode)+': '+r.stderr.decode(errors='replace')[-6000:])
    receipt=json.loads(r.stdout)
    if receipt['profile']!=profile or receipt['native_disposition']!='NATIVE_DIRECT_SUCCEEDED' or receipt['answers_sha256']!=sha(enc(row['answers'])):
        raise ValueError('native response identity')
    observed={n:base64.b64decode(b,validate=True) for n,b in receipt['files'].items()}
    if {n:sha(b) for n,b in observed.items() if n!='PLAN_INPUTS.json' or profile!='cp08'}!=row['outputs']:raise ValueError('native file oracle mismatch')
    digest=save(dest,observed)
    print('NATIVE_RENDER',json.dumps({'profile':profile,'archive_sha256':digest,'output_hashes':{n:sha(b) for n,b in observed.items()},'policy':receipt['policy'],'status':receipt['native_disposition']}),flush=True)
    return digest,receipt
def main(env):
    env=env.resolve()
    with tempfile.TemporaryDirectory(dir=env) as td:
        root=P(td)
        for profile in ('cp04-github','cp04-local'):
            render(env,profile,root/(profile+'.zip'))
        b=b'Synthetic native release plan input\n'
        render(env,'cp08',root/'cp08.zip',{'mode':'PLAN_ONLY','release_id':'DEMO-1','source_path':'synthetic/source.txt','source_text':b.decode(),'source_sha256':sha(b)})
        import zipfile
        with zipfile.ZipFile(root/'cp08.zip') as z:
            sidecar=json.loads(z.read('PLAN_INPUTS.json'))
            legacy=json.loads(z.read('RELEASE_RECIPE.json'))
            expected={'mode':'PLAN_ONLY','release_id':'DEMO-1','source':{'path':'synthetic/source.txt','bytes':len(b),'sha256':sha(b)},'required_artifacts':['EVIDENCE_REQUIRED.md','MANIFEST_CLOSEOUT.json','MANIFEST_PRODUCT.json','RELEASE_RECIPE.json'],'released':False}
            if sidecar!=expected or legacy['operation_mode']!='PLAN_ONLY' or legacy['source'] is not None or len(z.namelist())!=9:raise RuntimeError('plan-only integrity')
        print('PASS native CP08 eight unchanged plan files and verified sidecar; original placeholder remains unresolved')
        catalog=env/'deps'/'cases.json' 
        # Select native renderer as the case-local backend; runner's validation and receipts unchanged.
        if cp11_runner.run(root/'cp11',catalog,render_case=lambda p,d:render(env,p,d)):raise RuntimeError('CP11 native batch failed')
        for p in sorted((root/'cp11').glob('*.zip')):
            import zipfile
            case=p.stem
            if case not in cp11_runner.CASES:raise RuntimeError('unexpected case archive')
            with zipfile.ZipFile(p) as z:
                if {n:sha(z.read(n)) for n in z.namelist()}!=PROFILES[cp11_runner.CASES[case]]['outputs']:raise RuntimeError('independent golden readback')
        print('PASS CP11 native receipts reopened and all output members independently compared')
        denied=request(env,{'profile':'cp04-local','answers':PROFILES['cp04-github']['answers']})
        if denied.returncode!=20 or denied.stdout or b'wrong profile or invalid answers' not in denied.stderr:raise RuntimeError('wrong profile denial not witnessed: '+repr(denied.stderr))
        denied=request(env,{'profile':'../outside','answers':{}})
        if denied.returncode!=20 or denied.stdout:raise RuntimeError('traversal denial not witnessed')
        print('PASS profile mixing and traversal denied')
        blocked=cp11_runner.run(root/'fault',catalog,render_case=lambda p,d:render(env,p,d,wrong=p=='cp09-cli-default'))
        case='POS-CLI-DEFAULT-69141C9F9651'
        row=json.loads((root/'fault'/(case+'.json')).read_bytes())
        if blocked!=1 or row['status']!='FAILED' or 'child 20' not in row['detail'] or (root/'fault'/(case+'.zip')).exists():raise RuntimeError('false success or missing child failure')
        print('PASS real CP11 child denial retained; no successful output for denied case')
if __name__=='__main__':main(P(sys.argv[1]))
