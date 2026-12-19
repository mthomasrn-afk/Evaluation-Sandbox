"""Developer witness on a disposable hosted Docker runner."""
import json,pathlib,subprocess,sys,tempfile,os
from control import command,run_name,write,encode,absent,inspect_bytes,sha
P=pathlib.Path
root=pathlib.Path(tempfile.mkdtemp())
def cli(root,*args,code=0):
    r=subprocess.run([sys.executable,'control.py',*args,'--state',str(root)],capture_output=True,timeout=50)
    print(r.returncode,*args,r.stderr.decode()[:700],flush=True)
    if r.returncode!=code:
        print(r.stdout.decode()[:1200]); print(list(root.iterdir()))
        for f in root.glob('*.failure.json'): print(f.read_text()[:4000])
        raise RuntimeError('unexpected CLI exit')
    return json.loads(r.stdout) if not code else r.stderr.decode()
def case(n):
    p=root/n;p.mkdir(mode=0o700);return p
a=case('first')
for profile in ('inventory','documents'):
    cli(a,'plan',profile)
    result=cli(a,'generate',profile)
    readback=cli(a,'verify',profile)
    print('WITNESS',json.dumps({'worker':result['worker'],'verified':readback,'hashes':result['member_sha256']},sort_keys=True),flush=True)
    assert 'existing output' in cli(a,'generate',profile,code=20)
    assert sha((a/(profile+'.zip')).read_bytes())==readback['sha256']
mal=case('bad')
assert 'wrong profile' in cli(mal,'plan','inventory','--answers','documents.json',code=20)
for i,b in enumerate((b'{"project_id":"inventory","campaign_id":17}',P('documents.json').read_bytes())):
    req=mal/f'{i}.json';req.write_bytes(b)
    t=case('invalid-'+str(i));cli(t,'generate','inventory','--answers',str(req),code=20)
    assert 'invalid answers' in (t/'inventory.failure.json').read_text()
    assert not (t/'inventory.zip').exists()
t=case('occupied'); (t/'inventory.zip').write_bytes(b'unchanged')
cli(t,'generate','inventory',code=20);assert (t/'inventory.zip').read_bytes()==b'unchanged'
t=case('interrupt'); name=run_name(t,'inventory')
write(t/'inventory.receipt.json',encode({'profile':'inventory','container':name,'stage':'pending','attempt':1}))
p=subprocess.Popen(command(name),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
try:
    p.stdin.write(encode({'probe':'interrupt'}));p.stdin.close()
    import select
    assert select.select([p.stdout],[],[],15)[0] and p.stdout.readline()==b'INTERRUPT_READY\n'
    assert 'non-fresh' in cli(t,'generate','inventory',code=20)
    assert cli(t,'recover','inventory')['stage']=='interrupted'
    interrupted_exit=p.wait(timeout=15)
    assert interrupted_exit!=0 and absent(name) and not (t/'inventory.zip').exists()
    assert 'explicit retry' in cli(t,'generate','inventory',code=20)
    cli(t,'generate','inventory','--retry')
    assert (t/'inventory.zip').read_bytes()==(a/'inventory.zip').read_bytes()
    print('RECOVERY',interrupted_exit,'repeat bytes identical',flush=True)
finally:
    if p.poll() is None:
        subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=10);p.kill()
print('PASS bounded profile qualification',flush=True)
