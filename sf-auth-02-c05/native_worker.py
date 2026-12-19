"""Fixed application-facing worker; executes only the public, exact CP-12 template."""
import base64, errno, hashlib, importlib.metadata, json, os, pathlib, socket, sys, time
P=pathlib.Path
D=P(__file__).absolute().parent/'deps'
sys.path.insert(0,str(D))
import proj0072_qualification_harness as qhf
from proj0072_bounded_exec import execute_explicit, clean_environment
from acquire import sha
APP=P(__file__).parent
PROFILES=json.loads((APP/'profiles.json').read_bytes())
def guard(work,sentinel,port,public_ip):
    if os.name!='nt' or sys.version_info[:3]!=(3,12,10): raise ValueError('unexpected native runtime')
    for path in (APP/'mutate-probe',sentinel):
        try:path.open('ab').close()
        except PermissionError:pass
        else:raise ValueError('write probe was not contained')
    try:sentinel.read_bytes()
    except PermissionError:pass
    else:raise ValueError('outside read succeeded')
    observed={}
    for name,addr in [('loopback',('127.0.0.1',port)),('external',(public_ip,443))]:
        try:
            with socket.socket() as conn:
                conn.settimeout(2);conn.connect(addr)
        except OSError as e:
            if isinstance(e,TimeoutError): observed[name]='no connect within bound; host control connected'
            elif getattr(e,'winerror',None)==10013: observed[name]='WSAEACCES'
            else: raise ValueError('network probe '+name+' inconclusive: '+str(e)) from e
        else:raise ValueError('network unexpectedly reachable')
    return {'host':'native Windows','python':sys.version.split()[0],'copier':'9.18.2','outside_read':'denied','outside_write':'denied','runtime_write':'denied','network':observed}
def jbytes(d):return json.dumps(d,sort_keys=True).encode()+b'\n'
def files(root):
    out={}
    for p in root.rglob('*'):
        if getattr(p.lstat(),'st_file_attributes',0)&0x400 or (p.is_file() and p.stat().st_nlink!=1) or not (p.is_file() or p.is_dir()): raise ValueError('link or special file')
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
    root=P(sys.argv[1]); wrapper=json.loads((root/'input.json').read_bytes()); policy=guard(root,P(sys.argv[2]),wrapper['probe_port'],wrapper['public_ip'])
    for path,key in ((root,'work_identity'),(APP,'runtime_identity')):
        st=path.lstat()
        if list((st.st_dev,st.st_ino))!=wrapper[key] or st.st_file_attributes&0x400:raise ValueError('scoped directory identity')
    raw=jbytes(wrapper['request'])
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
    version=importlib.metadata.version('copier')
    if version!='9.18.2':
        meta=APP/'packages'/'copier-9.18.2.dist-info'/'METADATA'
        try: observed=sha(meta.read_bytes())
        except OSError as e: observed='read denied '+str(getattr(e,'winerror',None))
        raise ValueError('Copier identity: observed '+repr(version)+' metadata '+observed)
    work=root/'build'; work.mkdir(); out=work/'out';out.mkdir()
    answers=work/'answers.json';answers.write_bytes(jbytes(req['answers']))
    if not qhf.verify_identity({'id':profile,'path':str(answers),'sha256':sha(jbytes(row['answers']))},work)['match']:raise ValueError('answer identity')
    argv,cwd=qhf.build_command({'kind':'python','executable':sys.executable,'args':['-IBm','copier','copy','--defaults','--data-file',str(answers),str(tpl),str(out)],'cwd':'.'}, {})
    # DBE v0.1.0's strict Path.resolve invokes Win32 volume normalization,
    # unavailable to this restricted token. Reuse its ordinary bounded argv
    # transport, not its incompatible declaration front door.
    allowed=['PATH','HOME','TEMP','TMP','USERPROFILE','SYSTEMROOT','WINDIR']
    env=clean_environment(allowed+['GIT_CONFIG_NOSYSTEM','GIT_CONFIG_GLOBAL'],allowed,
        {'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'NUL'})
    before=hashes(files(work))
    result=execute_explicit(argv,cwd=work,env=env,timeout_seconds=25,max_output_bytes=65536)
    if result.exit_code!=0 or result.timed_out or (result.stdout_truncated or result.stderr_truncated):
        (root/'error.txt').write_text('Native DIRECT failed: '+repr(result)[:4000],encoding='utf-8');return 21
    after=hashes({n:b for n,b in files(work).items() if not n.startswith('out/')})
    if before!=after:raise ValueError('mutation outside declared output')
    observed=files(out)
    if hashes(observed)!=row['outputs']:
        print(json.dumps(hashes(observed),sort_keys=True),file=sys.stderr)
        raise ValueError('output oracle mismatch')
    if extra is not None:observed['PLAN_INPUTS.json']=jbytes(extra)
    if 'exercise' in wrapper and wrapper['exercise']:
        if not profile.startswith('cp09-'):raise ValueError('entrypoint witness not applicable')
        import subprocess
        b=subprocess.check_output([sys.executable,'-IB','-c','import sys;sys.path.insert(0,sys.argv[1]);from app.core import greeting;assert greeting(" Fixture ")=="Hello, Fixture!"',str(out/'src')],timeout=8)
        if profile.startswith('cp09-cli'):
            b=subprocess.check_output([sys.executable,'-IB','-c','import sys;sys.path.insert(0,sys.argv[1]);from app.cli import main;sys.exit(main(["--name","Fixture"]))',str(out/'src')],timeout=8)
            if b.strip()!=b'Hello, Fixture!':raise ValueError('CLI result')
        if hashes(files(out))!=row['outputs']:raise ValueError('entrypoint mutated output')
        policy['generated_entrypoint']='PASS'
    if sum(p.stat().st_size for p in root.rglob('*') if p.is_file())>32<<20:raise ValueError('logical workspace bound')

    (root/'result.json').write_bytes(jbytes({'profile':profile,'policy':policy,'native_disposition':'NATIVE_DIRECT_SUCCEEDED','answers_sha256':sha(answers.read_bytes()),'files':{n:base64.b64encode(b).decode() for n,b in sorted(observed.items())}}))
    return 0
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,OSError,KeyError,TypeError) as e:
        (P(sys.argv[1])/'error.txt').write_text('DENIED '+str(e),encoding='utf-8');sys.exit(20)
