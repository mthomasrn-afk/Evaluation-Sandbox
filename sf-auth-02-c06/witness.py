"""Developer regression through the same native entry points used by consumers."""
from pathlib import Path
import json, shutil, subprocess, sys, tempfile, zipfile

from acquire import PINS, members
from checkpoint import recover
from controller import APP, PROFILES, enc, render, sha
import cp11_runner

def denied(label,call,kind=(ValueError,FileExistsError)):
    try:call()
    except kind as exc:print('DENIED',label,str(exc),flush=True)
    else:raise AssertionError(label+' was accepted')

def readback(path,profile):
    with zipfile.ZipFile(path) as z:
        assert z.testzip() is None and len(z.namelist())==len(set(z.namelist()))
        hashes={n:sha(z.read(n)) for n in z.namelist()}
    assert {n:h for n,h in hashes.items() if n!='PLAN_INPUTS.json' or profile!='cp08'}==PROFILES[profile]['outputs']
    print('OBSERVED',json.dumps({'profile':profile,'outputs':hashes,'archive_sha256':sha(path.read_bytes())},sort_keys=True),flush=True)

def main():
    with tempfile.TemporaryDirectory(prefix='sf-auth-02-c06-') as td:
        root=Path(td)
        source=b'Synthetic release input\n'
        recipe={'mode':'PLAN_ONLY','release_id':'DEMO-1','source_path':'synthetic/source.txt',
                'source_text':source.decode(),'source_sha256':sha(source)}
        for p in ('cp04-github','cp04-local','cp07','cp08'):
            path=root/(p+'.zip')
            render(p,path,recipe if p=='cp08' else None);readback(path,p)
        with zipfile.ZipFile(root/'cp08.zip') as z:
            plan=json.loads(z.read('PLAN_INPUTS.json'))
            assert plan=={'mode':'PLAN_ONLY','release_id':'DEMO-1','source':{'path':'synthetic/source.txt','bytes':len(source),'sha256':sha(source)},
                          'required_artifacts':['EVIDENCE_REQUIRED.md','MANIFEST_CLOSEOUT.json','MANIFEST_PRODUCT.json','RELEASE_RECIPE.json'],'released':False}
            assert json.loads(z.read('RELEASE_RECIPE.json'))['source'] is None
        checkpoint=root/'state.json'
        raw=enc({'kind':'synthetic-reference','completed':['G1'],'next':'G2','payload':'Saved checkpoint\n'})
        checkpoint.write_bytes(raw)
        recover(checkpoint,sha(raw),root/'restored.zip')
        with zipfile.ZipFile(root/'restored.zip') as z:assert z.namelist()==['payload.txt'] and z.read('payload.txt')==b'Saved checkpoint\n'
        checkpoint.write_bytes(raw[:-2]);denied('truncated checkpoint',lambda:recover(checkpoint,sha(raw),root/'bad-recovery.zip'))
        assert not (root/'bad-recovery.zip').exists()
        catalog=APP/'deps'/'cases.json'
        assert cp11_runner.run(root/'cases',catalog)==0
        for case,profile in cp11_runner.CASES.items():
            path=root/'cases'/(case+'.zip')
            readback(path,profile)
            receipt=json.loads(path.with_suffix('.json').read_bytes())
            assert receipt['outputs']==PROFILES[profile]['outputs'] and receipt['zip_sha256']==sha(path.read_bytes())
            dest=root/profile;dest.mkdir()
            with zipfile.ZipFile(path) as z:
                for n in PROFILES[profile]['outputs']:
                    p=dest/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(z.read(n))
            source_arg=str(dest/'src')
            cmd=[sys.executable,'-IB','-c',
                 'import sys;sys.path.insert(0,sys.argv[1]);from app.core import greeting;assert greeting(" Fixture ")=="Hello, Fixture!"',source_arg]
            subprocess.run(cmd,check=True)
            if '-cli-' in profile:
                cmd[-2]='import sys;sys.path.insert(0,sys.argv[1]);from app.cli import main;sys.exit(main(["--name","Fixture"]))'
                assert subprocess.check_output(cmd).strip()==b'Hello, Fixture!'
            print('PASS generated entrypoint',profile,flush=True)
        print('PASS native CP11 four receipts and exact member readback',flush=True)
        bad_catalog=root/'catalog.json';bad_catalog.write_text('{}')
        denied('tampered CP11 catalog',lambda:cp11_runner.run(root/'not-started',bad_catalog))
        assert not (root/'not-started').exists()
        def wrong_case(p,d):
            if p=='cp09-cli-default':return render(p,d,answers=PROFILES['cp09-library-default']['answers'])
            return render(p,d)
        assert cp11_runner.run(root/'mixed',catalog,render_case=wrong_case)==1
        case='POS-CLI-DEFAULT-69141C9F9651'
        assert json.loads((root/'mixed'/f'{case}.json').read_bytes())['status']=='FAILED'
        assert not (root/'mixed'/f'{case}.zip').exists() and len(list((root/'mixed').glob('*.zip')))==3
        print('PASS CP11 native render rejection with no output and three independent successes',flush=True)
        dest=root/'bad.zip'
        denied('profile traversal',lambda:render('../escape',dest))
        denied('wrong answers',lambda:render('cp04-local',dest,answers=PROFILES['cp04-github']['answers']))
        for change in ({'mode':'PUBLISH'},{'source_path':'../escape.txt'},{'source_text':''},{'source_sha256':'0'*64}):
            denied('invalid plan input',lambda:render('cp08',dest,recipe|change))
        assert not dest.exists()
        sentinel=root/'sentinel.zip';sentinel.write_bytes(b'unchanged')
        denied('occupied destination',lambda:render('cp07',sentinel))
        assert sentinel.read_bytes()==b'unchanged'
        link=root/'alias'
        if sys.platform=='win32':
            target=root/'cp07-links';target.mkdir()
            subprocess.run(['cmd.exe','/d','/c','mklink','/J',str(link),str(target)],check=True,capture_output=True)
        else:
            target=root/'cp07-links';target.mkdir();link.symlink_to(target,target_is_directory=True)
        denied('linked destination parent',lambda:render('cp07',link/'escape.zip'))
        assert not (target/'escape.zip').exists()
        corrupt=root/'corrupt';corrupt.mkdir()
        pin=next(iter(PINS));(corrupt/pin).write_bytes(b'corrupt')
        denied('altered archive',lambda:members(pin,corrupt))
        staged=root/'test-deps'; t=staged/'templates'/'cp07'
        shutil.copytree(APP/'deps'/'templates'/'cp07',t)
        (t/'copier.yml').write_bytes((t/'copier.yml').read_bytes()+b'\n')
        denied('altered template',lambda:render('cp07',dest,deps=staged))
        assert not dest.exists()
        print('PASS native functional regression',sys.platform,flush=True)
if __name__=='__main__':main()
