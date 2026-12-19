"""Fixed application-facing worker; executes only the public, exact CP-12 template."""
import base64, errno, hashlib, importlib.metadata, json, os, pathlib, socket, sys, time
P=pathlib.Path
D=P('/opt/deps')
sys.path.insert(0,str(D))
import proj0072_qualification_harness as qhf
import proj0072_build_execution as dbe
from acquire import sha
APP=P(__file__).parent
PROFILES=json.loads((APP/'profiles.json').read_bytes())
def guard():
    def mount(name):
        return next(x.split() for x in P('/proc/self/mountinfo').read_text().splitlines() if x.split()[4]==name)
    root,work=mount('/'),mount('/work')
    if os.getuid()!=65534 or 'ro' not in root[5].split(',') or work[work.index('-')+1]!='tmpfs': raise ValueError('host mount or uid')
    if (os.statvfs('/work').f_blocks * os.statvfs('/work').f_frsize)>32<<20: raise ValueError('workspace capacity')
    status=P('/proc/self/status').read_text()
    if '\nNoNewPrivs:\t1\n' not in status or '\nCapEff:\t0000000000000000\n' not in status: raise ValueError('privileges')
    if set(os.listdir('/sys/class/net'))!={'lo'}: raise ValueError('non-loopback interface')
    pidcap=P('/sys/fs/cgroup/pids.max').read_text().strip()
    if pidcap!='24': raise ValueError('unexpected pids cap')
    try:
        with socket.socket() as s:
            s.settimeout(1); s.connect(('192.0.2.1',443))
    except OSError as e:
        if e.errno not in {errno.ENETUNREACH,errno.EHOSTUNREACH}: raise
    else: raise ValueError('unexpected egress')
    try: P('/opt/app/deny-probe').touch(exist_ok=False)
    except OSError as e:
        if e.errno not in {errno.EROFS,errno.EACCES}: raise
    else: raise ValueError('writable source')
    return {'uid':os.getuid(),'root_read_only':True,'storage_bytes':os.statvfs('/work').f_blocks*os.statvfs('/work').f_frsize,'pids_max':int(pidcap),'network':'loopback-only; external test route unreachable'}
def jbytes(d):return json.dumps(d,sort_keys=True).encode()+b'\n'
def files(root):
    out={}
    for p in root.rglob('*'):
        if p.is_symlink() or not (p.is_file() or p.is_dir()): raise ValueError('link or special file')
        if p.is_file():
            if p.stat().st_size>1<<20 or len(out)>=100:raise ValueError('output bound')
            out[p.relative_to(root).as_posix()]=p.read_bytes()
    if sum(map(len,out.values()))>1<<20:raise ValueError('aggregate bound')
    return out
def hashes(d):return {n:sha(b) for n,b in d.items()}
def plan(profile, recipe):
    import re
    if not isinstance(recipe,dict) or set(recipe)!={'mode','release_id','source_path','source_text','source_sha256'}:raise ValueError('recipe shape')
    if recipe['mode']!='PLAN_ONLY' or recipe['release_id']!=PROFILES[profile]['answers']['release_id']:raise ValueError('recipe scope')
    if not isinstance(recipe['source_path'],str) or not re.fullmatch(r'[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*[.]txt',recipe['source_path']):raise ValueError('source path')
    if not isinstance(recipe['source_text'],str) or not recipe['source_text'] or len(recipe['source_text'].encode())>4096:raise ValueError('source missing or oversized')
    if sha(recipe['source_text'].encode())!=recipe['source_sha256']:raise ValueError('source identity')
    return {'mode':'PLAN_ONLY','release_id':recipe['release_id'],'source':{'path':recipe['source_path'],'bytes':len(recipe['source_text'].encode()),'sha256':recipe['source_sha256']},'required_artifacts':['EVIDENCE_REQUIRED.md','MANIFEST_CLOSEOUT.json','MANIFEST_PRODUCT.json','RELEASE_RECIPE.json'],'released':False}
def main():
    policy=guard()
    raw=sys.stdin.buffer.read(16385)
    if len(raw)>16384:raise ValueError('request bound')
    def unique(pairs):
        d=dict(pairs)
        if len(d)!=len(pairs):raise ValueError('duplicate keys')
        return d
    req=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(req,dict):raise ValueError('request type')
    profile=req['profile'];row=PROFILES[profile]
    keys={'profile','answers'}|({'recipe'} if profile=='cp08' else set())
    if set(req)!=keys or req['answers']!=row['answers']: raise ValueError('wrong profile or invalid answers')
    extra=plan(profile,req['recipe']) if profile=='cp08' else None
    tpl=D/'templates'/profile
    if hashes(files(tpl))!=row['members']:raise ValueError('template integrity')
    if importlib.metadata.version('copier')!='9.18.2':raise ValueError('Copier identity')
    work=P('/work/build'); work.mkdir(); out=work/'out';out.mkdir()
    answers=work/'answers.json';answers.write_bytes(jbytes(req['answers']))
    if not qhf.verify_identity({'id':profile,'path':str(answers),'sha256':sha(jbytes(row['answers']))},work)['match']:raise ValueError('answer identity')
    argv,cwd=qhf.build_command({'kind':'python','executable':sys.executable,'args':['-IBm','copier','copy','--defaults','--data-file',str(answers),str(tpl),str(out)],'cwd':'.'}, {})
    decl={'schema':'proj0072.build-execution-declaration.v1','request_id':profile,'build_root':str(work),'observed_roots':[str(work)],
      'allowed_mutation_roots':[str(out)],'network':{'policy':'DENY'},
      'environment':{'allowlist':['PATH','HOME','TMPDIR','GIT_CONFIG_NOSYSTEM','GIT_CONFIG_GLOBAL'],'inherit':['PATH','HOME','TMPDIR'],'set':{'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}},
      'bounds':{'timeout_seconds':25,'max_output_bytes':65536,'max_snapshot_files':100,'max_snapshot_bytes':1048576},
      'result_policy':{'success_exit_codes':[0],'expected_failure_exit_codes':[]},
      'backend':{'kind':'DIRECT','steps':[{'argv':argv,'cwd':cwd,'boundary':'direct'}]}}
    dp=P('/work/declaration.json');dp.write_bytes(jbytes(decl))
    result=dbe.run(dp,P('/work/evidence'))
    if result['disposition']!='BUILD_SUCCEEDED':
        print(json.dumps(result,sort_keys=True),file=sys.stderr);return 21
    observed=files(out)
    if hashes(observed)!=row['outputs']:
        print(json.dumps(hashes(observed),sort_keys=True),file=sys.stderr)
        raise ValueError('output oracle mismatch')
    if extra is not None:observed['PLAN_INPUTS.json']=jbytes(extra)
    print(json.dumps({'profile':profile,'policy':policy,'dbe_disposition':result['disposition'],'answers_sha256':sha(answers.read_bytes()),'files':{n:base64.b64encode(b).decode() for n,b in sorted(observed.items())}},sort_keys=True))
    return 0
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,OSError,KeyError,TypeError) as e:
        print('DENIED',e,file=sys.stderr);sys.exit(20)
