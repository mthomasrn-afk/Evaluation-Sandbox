"""Fixed application-facing worker; executes only the public, exact CP-12 template."""
import base64, errno, hashlib, importlib.metadata, json, os, pathlib, socket, sys, time
P=pathlib.Path
D=P('/opt/deps')
sys.path.insert(0,str(D))
import proj0072_qualification_harness as qhf
import proj0072_build_execution as dbe
from acquire import sha
APP=P(__file__).parent
ANSWERS={
    'inventory':'62186c7bd9abbe970acae3ecf282224c72a82eeead6c3ae21599c847a284f44b',
    'documents':'287fbc9043e469af4611df1680b1a4f24c1b3b990da4953db0deda16aef110a9',
}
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
def plan(profile,answers):
    if profile not in ANSWERS or answers!={'project_id':profile,'campaign_id':'synthetic-qualification'}: raise ValueError('wrong profile or invalid answers')
    if type(answers)!=dict or any(type(v)!=str for v in answers.values()): raise ValueError('invalid answer types')
    for p,h in ANSWERS.items():
        if not qhf.verify_identity({'id':p,'path':str(APP/(p+'.json')),'sha256':h},APP)['match']: raise ValueError('fixture identity')
    argv,cwd=qhf.build_command({'kind':'python','executable':sys.executable,
      'args':['-IBm','copier','copy','--defaults','--data-file','/work/build/answers.json',str(D/'template'),'/work/build/out'],
      'cwd':'.'}, {})
    return {'schema':'proj0072.build-execution-declaration.v1','request_id':profile,'build_root':'/work/build','observed_roots':['/work/build'],
     'allowed_mutation_roots':['/work/build/out'],'network':{'policy':'DENY'},
     'environment':{'allowlist':['PATH','HOME','TMPDIR','GIT_CONFIG_NOSYSTEM','GIT_CONFIG_GLOBAL'],'inherit':['PATH','HOME','TMPDIR'],
          'set':{'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null'}},
     'bounds':{'timeout_seconds':25,'max_output_bytes':65536,'max_snapshot_files':100,'max_snapshot_bytes':1048576},
     'result_policy':{'success_exit_codes':[0],'expected_failure_exit_codes':[]},
     'backend':{'kind':'DIRECT','steps':[{'argv':argv,'cwd':cwd,'boundary':'direct'}]}}
def main():
    policy=guard()
    req=json.loads(sys.stdin.buffer.read(2049))
    if req.get('probe')=='interrupt' and req=={'probe':'interrupt'}:
        P('/work/partial').write_text('uncommitted')
        print('INTERRUPT_READY',flush=True)
        time.sleep(80); raise ValueError('interruption probe was not stopped')
    if set(req)!={'profile','answers'}: raise ValueError('request shape')
    profile=req['profile']; decl=plan(profile,req['answers'])
    if importlib.metadata.version('copier')!='9.18.2': raise ValueError('Copier version')
    work=P('/work/build'); work.mkdir(); (work/'out').mkdir()
    a=work/'answers.json'; a.write_bytes((APP/(profile+'.json')).read_bytes())
    dp=P('/work/declaration.json'); dp.write_text(json.dumps(decl,sort_keys=True))
    result=dbe.run(dp,P('/work/evidence'))
    if result['disposition']!='BUILD_SUCCEEDED':
        print(json.dumps(result,sort_keys=True),file=sys.stderr); return 21
    out=work/'out'
    files={str(p.relative_to(out)):base64.b64encode(p.read_bytes()).decode() for p in sorted(out.rglob('*')) if p.is_file()}
    print(json.dumps({'profile':profile,'policy':policy,'dbe':result,'answer_sha256':sha(a.read_bytes()),'files':files},sort_keys=True))
    return 0
if __name__=='__main__':
    try: sys.exit(main())
    except (ValueError,OSError,KeyError,TypeError) as e:
        print('DENIED',e,file=sys.stderr);sys.exit(20)
