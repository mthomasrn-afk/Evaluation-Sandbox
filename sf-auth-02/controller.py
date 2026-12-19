"""Trusted controller for the fixed renderer; never forwards caller paths to Docker."""
import base64, hashlib, json, pathlib, subprocess, uuid, io, zipfile
P=pathlib.Path
APP=P(__file__).resolve().parent
PROFILES=json.loads((APP/'profiles.json').read_bytes())
IMAGE='functional-copier:local'
def sha(x):return hashlib.sha256(x).hexdigest()
def enc(x):return json.dumps(x,sort_keys=True).encode()+b'\n'
def call(req,raw=False):
    name='functional-copier-'+uuid.uuid4().hex
    argv=['docker','run','--rm','-i','--name',name,'--read-only','--network','none','--ipc','none',
          '--cap-drop','ALL','--security-opt','no-new-privileges','--user','65534:65534',
          '--cpus','1','--memory','192m','--memory-swap','384m','--pids-limit','24',
          '--ulimit','fsize=4194304:4194304','--tmpfs','/work:rw,nosuid,nodev,noexec,size=32m,mode=1777',
          '-e','HOME=/work','-e','TMPDIR=/work',IMAGE]
    try:return subprocess.run(argv,input=req if raw else enc(req),capture_output=True,timeout=40,check=False)
    except subprocess.TimeoutExpired:
        subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=10)
        raise
def verify(response,profile):
    if response.returncode:raise RuntimeError('child '+str(response.returncode)+': '+response.stderr.decode(errors='replace')[-6000:])
    row=PROFILES[profile]
    result=json.loads(response.stdout)
    if result['profile']!=profile or result['dbe_disposition']!='BUILD_SUCCEEDED' or result['answers_sha256']!=sha(enc(row['answers'])):raise ValueError('response identity')
    files={n:base64.b64decode(b,validate=True) for n,b in result['files'].items()}
    seen={n:sha(b) for n,b in files.items() if n!='PLAN_INPUTS.json' or profile!='cp08'}
    if seen!=row['outputs']:raise ValueError('unexpected or changed output')
    return files,result
def save(path,files):
    # Caller chooses output location in the host process; existing destinations,
    # including links, are never opened for writing.
    for parent in path.absolute().parents:
        if parent.is_symlink() or (hasattr(parent,'is_junction') and parent.is_junction()):raise ValueError('unsafe parent')
    mem=io.BytesIO()
    with zipfile.ZipFile(mem,'w') as z:
        for n,b in sorted(files.items()):z.writestr(zipfile.ZipInfo(n,(1980,1,1,0,0,0)),b)
    with path.open('xb') as f:f.write(mem.getvalue())
    with zipfile.ZipFile(path) as z:
        if z.testzip() is not None or z.namelist()!=sorted(files) or {n:z.read(n) for n in z.namelist()}!=files:raise ValueError('independent ZIP readback')
    return sha(mem.getvalue())
def render(profile,dest,recipe=None):
    row=PROFILES[profile]; req={'profile':profile,'answers':row['answers']}
    if recipe is not None:req['recipe']=recipe
    files,result=verify(call(req),profile)
    return save(dest,files),result
if __name__=='__main__':
    import argparse
    a=argparse.ArgumentParser();a.add_argument('profile',choices=sorted(PROFILES));a.add_argument('output',type=P);a.add_argument('--recipe',type=P)
    x=a.parse_args(); recipe=json.loads(x.recipe.read_bytes()) if x.recipe else None
    print(render(x.profile,x.output,recipe)[0])
