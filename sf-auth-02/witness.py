import json, pathlib, tempfile, zipfile, subprocess, sys
from controller import APP,PROFILES,call,render,sha,enc,verify,save
P=pathlib.Path
def deny(req):
    r=call(req,raw=isinstance(req,bytes));assert r.returncode==20 and not r.stdout,(r.returncode,r.stdout,r.stderr)
    print('PASS denial',r.stderr.decode().strip(),flush=True)
def main(group):
    with tempfile.TemporaryDirectory() as tmp:
        root=P(tmp)
        sentinel=root/'sentinel';sentinel.write_bytes(b'UNCHANGED')
        if group=='cp11':
            result=subprocess.run([sys.executable,'-B','cp11_runner.py',str(root/'cp11'),'deps/cases.json'],check=True)
            for f in (root/'cp11').glob('*.zip'):
                role='cli' if 'CLI' in f.name else 'library'
                mode='py311' if 'PY311' in f.name else 'default'
                ident=f'cp09-{role}-{mode}'
                with zipfile.ZipFile(f) as z:
                    assert {n:sha(z.read(n)) for n in z.namelist()}==PROFILES[ident]['outputs']
                    z.extractall(root/ident)
                src=root/ident/'src'
                cmd=[sys.executable,'-B','-c',f'import sys;sys.path.insert(0,{str(src)!r});from app.core import greeting;assert greeting("  Fixture ")=="Hello, Fixture!"']
                subprocess.run(cmd,check=True)
                if role=='cli':
                    cmd[-1]=f'import sys;sys.path.insert(0,{str(src)!r});from app.cli import main;sys.exit(main(["--name","Fixture"]))'
                    assert subprocess.check_output(cmd).strip()==b'Hello, Fixture!'
                print('PASS reopened CP11 evidence and exercised generated entry point',ident,flush=True)
            bad=root/'bad.json';bad.write_text('{}')
            p=subprocess.run([sys.executable,'-B','cp11_runner.py',str(root/'denied'),str(bad)],capture_output=True)
            assert p.returncode and not (root/'denied').exists()
            print('PASS tampered CP11 catalog rejected')
            return
        for ident in [k for k in PROFILES if not k.startswith('cp09')]:
            path=root/(ident+'.zip')
            recipe=None
            if ident=='cp08':
                b=b'Example release input\n'
                recipe={'mode':'PLAN_ONLY','release_id':'DEMO-1','source_path':'synthetic/source.txt','source_text':b.decode(),'source_sha256':sha(b)}
            h,r=render(ident,path,recipe)
            repeat=root/(ident+'-repeat.zip');h2,_=render(ident,repeat,recipe)
            assert h==h2 and path.read_bytes()==repeat.read_bytes()
            with zipfile.ZipFile(path) as z:
                outputs={n:sha(z.read(n)) for n in z.namelist() if n!='PLAN_INPUTS.json'}
                assert outputs==PROFILES[ident]['outputs'] and z.testzip() is None
                if ident=='cp08':
                    p=json.loads(z.read('PLAN_INPUTS.json'))
                    assert p=={'mode':'PLAN_ONLY','release_id':'DEMO-1','released':False,'source':{'path':'synthetic/source.txt','bytes':len(b),'sha256':sha(b)},'required_artifacts':['EVIDENCE_REQUIRED.md','MANIFEST_CLOSEOUT.json','MANIFEST_PRODUCT.json','RELEASE_RECIPE.json']}
                    assert set(p['required_artifacts'])<=set(z.namelist())
            r.pop('files');print('PASS',ident,h,json.dumps(r,sort_keys=True),flush=True)
        try:save(sentinel,{'not-written':b'unchanged'})
        except FileExistsError:pass
        else:raise AssertionError('occupied target')
        link=root/'link';link.symlink_to(root,target_is_directory=True)
        try:save(link/'never.zip',{'not-written':b'unchanged'})
        except ValueError:pass
        else:raise AssertionError('link target')
        assert not (root/'never.zip').exists() and sentinel.read_bytes()==b'UNCHANGED'
        print('PASS occupied destination and symlink ancestor refused')
        deny(b'{')
        deny({'profile':'../escape','answers':{}})
        deny({'profile':'cp04-local','answers':PROFILES['cp04-github']['answers']})
        deny({'profile':'cp09-cli-default','answers':PROFILES['cp09-library-default']['answers']})
        for delta in ({'source_path':'../escape.txt'},{'source_text':''},{'source_sha256':'0'*64},{'mode':'PUBLISH'}):
            deny({'profile':'cp08','answers':PROFILES['cp08']['answers'],'recipe':recipe|delta})
        state=root/'state.json'; raw=enc({'kind':'synthetic-reference','completed':['G1'],'next':'G2','payload':'Saved checkpoint\n'});state.write_bytes(raw)
        dest=root/'recovered.zip'
        subprocess.run([sys.executable,'-B','checkpoint.py',str(state),sha(raw),str(dest)],check=True)
        with zipfile.ZipFile(dest) as z:assert z.namelist()==['payload.txt'] and z.read('payload.txt')==b'Saved checkpoint\n'
        state.write_bytes(raw[:-2])
        p=subprocess.run([sys.executable,'-B','checkpoint.py',str(state),sha(raw),str(root/'bad.zip')],capture_output=True)
        assert p.returncode and not (root/'bad.zip').exists()
        print('PASS fresh checkpoint recovery and truncated source denial')
if __name__=='__main__':main(sys.argv[1])
