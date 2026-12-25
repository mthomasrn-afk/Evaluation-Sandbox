"""Same actual Factory Inspect stdlib workload for native and container routes."""
import pathlib, subprocess,sys,hashlib,json,os,re
root=pathlib.Path(__file__).resolve().parent
product=root/'Factory_Inspect_v0.1.2'
fixture=root/'fixture.txt'
assert fixture.read_bytes()==b'factory-fixture\n'
result={}
def run(argv):
 p=subprocess.run(argv,cwd=product,capture_output=True)
 return p
envpath=root/'only-python';envpath.mkdir(exist_ok=True)
exe=envpath/'python'; 
if not exe.exists():exe.symlink_to(sys.executable)
os.environ['PATH']=str(envpath)
p=run([sys.executable,'-m','compileall','-q','factory_inspect.py','tests']);assert p.returncode==0,p.stderr.decode(errors='replace')
p=run([sys.executable,'-m','unittest','discover','-s','tests','-v'])
sys.stderr.write(p.stderr.decode(errors='replace'));assert p.returncode==0
tests=re.findall(r'^(test_\S+) .*? \.\.\. (.*)$',p.stderr.decode(),flags=re.M)
assert len(tests)>=10 and all(status=='ok' or status.startswith('skipped') for _,status in tests)
result['tests']=[{'name':n,'status':s} for n,s in sorted(tests)];result['compiled']=True
f=product/'sample.json';f.write_bytes(b'{"z":2,"a":1}\n')
p=run([sys.executable,'factory_inspect.py','normalize-json','-p',str(f)])
assert p.returncode==0;d=json.loads(p.stdout);assert d['ok'] and d['data']['normalized']=='{"a":1,"z":2}'
result['normalized']=d['data']['normalized'];result['fixture_sha256']=hashlib.sha256(fixture.read_bytes()).hexdigest()
# deliberate adverse path and explicit recovery
p=run([sys.executable,'factory_inspect.py','hash','-p',str(product/'absent-file')])
d=json.loads(p.stdout); assert p.returncode!=0 and not d['ok'] and d['error']['code']=='NOT_FOUND'
result['missing_refusal']=d['error']['code'];result['negative_exit']=p.returncode
p=run([sys.executable,'factory_inspect.py','hash','-p',str(fixture)])
d=json.loads(p.stdout);assert p.returncode==0 and d['ok'];result['recovery']=True
f.unlink()
print(json.dumps(result,sort_keys=True,separators=(',',':')))
