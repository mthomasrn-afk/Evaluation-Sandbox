"""Supplement only: real child denial in CP11, repeat equality and confinement fail-closed."""
import json, tempfile, subprocess, sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
import controller as c
import cp11_runner as runner
root=Path.cwd()
with tempfile.TemporaryDirectory() as d:
    p=Path(d)
    original=c.call
    def changed(req,raw=False):
        if req['profile']=='cp09-cli-default':
            return original({'profile':req['profile'],'answers':c.PROFILES['cp09-library-default']['answers']})
        return original(req,raw=raw)
    c.call=changed
    failed=p/'fault'
    rc=runner.run(failed,root/'deps/cases.json')
    case='POS-CLI-DEFAULT-69141C9F9651'
    r=json.loads((failed/(case+'.json')).read_bytes())
    assert rc==1 and r['status']=='FAILED' and 'child 20:' in r['detail'] and not (failed/(case+'.zip')).exists()
    c.call=original
    sums={}
    for ident in sorted(runner.CASES.values()):
        dest=p/(ident+'.zip')
        digest,_=c.render(ident,dest)
        if ident=='cp09-cli-default':
            assert digest=='502d2bf19c5f71050fd81f87f366ac2656200dbdfd1092fac482927889004d8c'
        else:
            oldcase=next(k for k,v in runner.CASES.items() if v==ident)
            assert dest.read_bytes()==(failed/(oldcase+'.zip')).read_bytes()
        sums[ident]=digest
    print('PASS CP11 real child denial; failed return and no ZIP; other cases completed')
    print('PASS fresh CP09 repeats',json.dumps(sums,sort_keys=True))
    r=subprocess.run(['docker','run','--rm','-i','--read-only','--network','none','--tmpfs','/work:rw,size=32m',c.IMAGE],input=c.enc({'profile':'cp07','answers':c.PROFILES['cp07']['answers']}),capture_output=True,timeout=30)
    assert r.returncode==20 and not r.stdout and b'host mount or uid' in r.stderr
    print('PASS omitted confinement denied before DBE')
