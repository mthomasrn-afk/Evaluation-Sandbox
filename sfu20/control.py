"""Host lifecycle for the two frozen public profiles, with verified output and explicit recovery."""
import argparse,base64,fcntl,hashlib,json,os,pathlib,shutil,subprocess,time,sys,zipfile
P=pathlib.Path
ROOT=P(__file__).resolve().parent
ORACLE='ef524f2836f09b0c49fbe9cf6fe325a1e0f73f9e07f80ccfc07903d590b9c8bd'
IMAGE='sfu20-rc1:local'
def sha(x): return hashlib.sha256(x).hexdigest()
def encode(x): return (json.dumps(x,sort_keys=True,separators=(',',':'))+'\n').encode()
def syncdir(p):
    fd=os.open(p,os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)
def write(path, data):
    tmp=path.with_suffix('.tmp')
    with tmp.open('wb') as f: f.write(data); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,path); syncdir(path.parent)
def docker(*args,**kw):
    return subprocess.run(['docker',*args],capture_output=True,timeout=40,**kw)
def command(name,image=IMAGE):
    return ['docker','run','--rm','--interactive','--name',name,'--read-only','--network','none','--ipc','none',
      '--cap-drop','ALL','--security-opt','no-new-privileges','--user','65534:65534','--memory','192m','--cpus','1',
      '--pids-limit','24','--ulimit','fsize=4194304:4194304','--tmpfs','/work:rw,nosuid,nodev,noexec,size=32m,mode=1777',
      '-e','HOME=/work','-e','TMPDIR=/work','-e','LC_ALL=C.UTF-8',image]
def run_name(state,profile):
    return 'sfu20-'+sha(os.fsencode(state.resolve())+profile.encode())[:24]
def absent(name):
    r=docker('ps','-a','--filter','name=^/'+name+'$','--format','{{.Names}}')
    if r.returncode: raise ValueError('cannot verify container state')
    return not r.stdout.strip()
def stop(name):
    if not absent(name):
        docker('rm','-f',name)
    if not absent(name): raise ValueError('container still present')
def oracle():
    b=(ROOT/'oracle.json').read_bytes()
    if sha(b)!=ORACLE: raise ValueError('frozen verifier identity')
    return json.loads(b)
def inspect_bytes(data):
    from io import BytesIO
    expected=oracle()
    with zipfile.ZipFile(BytesIO(data)) as z:
        if len(z.namelist())!=len(expected) or z.testzip() is not None: raise ValueError('bad output archive')
        if {p:sha(z.read(p)) for p in z.namelist()}!=expected: raise ValueError('independent output mismatch')
def generate(root,profile,answers,retry=False):
    name=run_name(root,profile); dest=root/(profile+'.zip'); journal=root/(profile+'.receipt.json')
    prev=json.loads(journal.read_bytes()) if journal.exists() else {}
    if dest.exists() or dest.is_symlink() or prev.get('stage') not in {None,'interrupted'}: raise ValueError('existing output or non-fresh operation')
    if bool(prev)!=retry or not absent(name): raise ValueError('explicit retry required after recovery, or live container exists')
    if len(answers)>1024: raise ValueError('oversized request')
    ident=docker('image','inspect','--format','{{.Id}}',IMAGE)
    if ident.returncode: raise ValueError('candidate image unavailable')
    s={'profile':profile,'stage':'pending','container':name,'image':ident.stdout.decode().strip(),'attempt':prev.get('attempt',0)+1,'answer_request_sha256':sha(answers)}
    write(journal,encode(s))
    r=subprocess.run(command(name,s['image']),input=encode({'profile':profile,'answers':json.loads(answers)}),capture_output=True,timeout=40)
    if r.returncode or not absent(name):
        write(root/(profile+'.failure.json'),encode({'status':r.returncode,'stderr':r.stderr.decode(errors='replace')[:16000]}))
        raise ValueError('failed contained generation; recover explicitly')
    if len(r.stdout)>262144: raise ValueError('worker response too large')
    result=json.loads(r.stdout)
    if result['profile']!=profile or result['answer_sha256']!=sha((ROOT/(profile+'.json')).read_bytes()) or result['dbe']['disposition']!='BUILD_SUCCEEDED': raise ValueError('worker evidence mismatch')
    files=result.pop('files')
    real={n:base64.b64decode(v,validate=True) for n,v in files.items()}
    digests={n:sha(b) for n,b in real.items()}
    if digests!=oracle(): raise ValueError('independent output mismatch')
    pending=root/(profile+'.part')
    with pending.open('xb') as f:
        with zipfile.ZipFile(f,'w',compression=zipfile.ZIP_STORED) as z:
            for n,b in sorted(real.items()):
                entry=zipfile.ZipInfo(n,(1980,1,1,0,0,0));entry.external_attr=0o100644<<16;z.writestr(entry,b)
        f.flush();os.fsync(f.fileno())
    inspect_bytes(pending.read_bytes())
    os.link(pending,dest); syncdir(root); pending.unlink(); syncdir(root)
    out=dest.read_bytes(); inspect_bytes(out)
    record={**s,'stage':'complete','output_sha256':sha(out),'output_bytes':len(out),'member_sha256':digests,'worker':result}
    write(journal,encode(record))
    return record
def recover(root,profile):
    journal=root/(profile+'.receipt.json'); s=json.loads(journal.read_bytes())
    name=run_name(root,profile)
    if s.get('stage')!='pending' or s.get('container')!=name or s.get('profile')!=profile: raise ValueError('no matching pending attempt')
    stop(name)
    if any((root/(profile+x)).exists() for x in ('.zip','.part')): raise ValueError('output requires review; retained')
    s['stage']='interrupted'; write(journal,encode(s)); return s
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('verb',choices=['plan','generate','verify','status','recover']);p.add_argument('profile',choices=['inventory','documents'])
    p.add_argument('--state',required=True,type=P);p.add_argument('--answers',type=P);p.add_argument('--retry',action='store_true')
    a=p.parse_args(); root=a.state
    if root.is_symlink() or not root.is_dir() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
        raise ValueError('state must be an existing trusted operator-owned mode 0700 directory')
    file=a.answers or ROOT/(a.profile+'.json')
    with (root/(a.profile+'.lock')).open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.verb=='generate': r=generate(root,a.profile,file.read_bytes(),a.retry)
        elif a.verb=='recover': r=recover(root,a.profile)
        elif a.verb=='status': r=json.loads((root/(a.profile+'.receipt.json')).read_bytes())
        elif a.verb=='verify':
            b=(root/(a.profile+'.zip')).read_bytes();inspect_bytes(b)
            r=json.loads((root/(a.profile+'.receipt.json')).read_bytes())
            if r.get('stage')!='complete' or r.get('output_sha256')!=sha(b) or r.get('output_bytes')!=len(b): raise ValueError('receipt mismatch')
            r={'verified':True,'sha256':sha(b),'members':len(oracle())}
        else:
            b=file.read_bytes()
            if len(b)>1024 or json.loads(b)!={'project_id':a.profile,'campaign_id':'synthetic-qualification'}: raise ValueError('wrong profile or invalid answers')
            r={'profile':a.profile,'render_engine':'Copier 9.18.2','input_sha256':sha(b),'oracle_sha256':ORACLE,'oracle_members':len(oracle())}
        print(encode(r).decode(),end='')
if __name__=='__main__':
    try: main()
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as e: print('STOP',e,file=sys.stderr);sys.exit(20)
