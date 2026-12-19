"""Trusted setup before network-isolated execution; no incumbent executable is installed."""
import hashlib,json,pathlib,stat,urllib.request,zipfile,sys
P=pathlib.Path
REV='36cb7a8a80c9882feb1f96c78ef54618a41d9250'
URL=f'https://raw.githubusercontent.com/mthomasrn-afk/Software-Factory/{REV}/'
PINS={'CP04_Environment_Platform_v0.1.0.zip': 'edd464ac1a8df6a9472be9575613c1c2574e11e02237c317bcea48ed9c707e88', 'CP07_Recovery_Checkpoint_v0.1.0.zip': '33de9fa7ab6616de61e07b7ea94ded258d6c5ad5d0ecbe755877dc2fed732663', 'CP08_Release_Template_v0.1.0.zip': 'd9d3998b2380c28012d0afecb842a3a8bc4e1bfc6712b8e084bbd81b0fa6f47f', 'CP09_Python_Scaffolds_v0.1.0.zip': '07397f2b7e8630e409efc78fd9f219c050b2110d5c5b37eaf9b4f83d0f362d14', 'CP11_Automated_Template_Qualification_v0.1.0_Source_Candidate.zip': 'd46f02743a88137f6fbca514e2589590dbe3ca33c4806670f96fadd39ff5c804', 'Deterministic_Build_Execution_Profile_v0.1.0.zip': 'f7ffd4f8d4c2444b50d287c33888b47cc433bfc794af51c9a2c168733d28e222', 'Portable_Copier_Runtime.zip': '855e77d51f7ffa93ca21719c0172242d80f76d4ba42ee09eace51b1e54dd801e', 'Qualification_Acceptance_Harness_Framework_v0.1.1.zip': '7b475d438fe509f5c3371aa51cff1072cbebc38c3bd92f59410a67dcf12d8ad6'}
def sha(b): return hashlib.sha256(b).hexdigest()
def members(name, folder=None):
    if folder: data=(folder/name).read_bytes()
    else:
        with urllib.request.urlopen(URL+name,timeout=30) as f: data=f.read(32<<20)
    if sha(data)!=PINS[name]: raise ValueError('archive identity: '+name)
    import io
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names=[x.filename for x in z.infolist() if not x.is_dir()]
        for x in z.infolist():
            if '..' in x.filename.split('/') or x.filename.startswith('/') or '\\' in x.filename or stat.S_ISLNK(x.external_attr>>16): raise ValueError('unsafe member')
        if len(set(s.casefold() for s in names))!=len(names) or z.testzip() is not None: raise ValueError('duplicate or CRC')
        manifest,= [s for s in names if P(s).name in {'MANIFEST.json','MANIFEST_SHA256.json'} and len(P(s).parts)<=2]
        prefix=manifest[:-len(P(manifest).name)]
        declared=json.loads(z.read(manifest))['files']
        bypath={r['path']:r for r in declared}
        if len(bypath)!=len(declared) or set(names)-{manifest}!={prefix+n for n in bypath}: raise ValueError('manifest coverage: '+name)
        out={}
        for n,r in bypath.items():
            b=z.read(prefix+n)
            if len(b)!=r['bytes'] or sha(b)!=r['sha256']: raise ValueError('member identity: '+n)
            out[n]=b
        print('PASS dependency',name,PINS[name],len(out),flush=True)
        return out
def setup(out,folder=None):
    out.mkdir()
    profiles=json.loads(P('profiles.json').read_bytes())
    for name in PINS:
        d=members(name,folder)
        for ident,r in profiles.items():
            if r['bundle']!=name: continue
            prefix=r['prefix']+'/'
            chosen={n[len(prefix):]:b for n,b in d.items() if n.startswith(prefix)}
            if {n:sha(b) for n,b in chosen.items()}!=r['members']: raise ValueError('profile members')
            for n,b in chosen.items(): write(out/'templates'/ident/n,b)
        for n,b in d.items():
            if n.startswith(('wheelhouse/','proj0072_')) or n=='requirements-copier-linux.lock':
                write(out/n,b)
            if name.startswith('CP11_') and n=='cases/CASE_CATALOG.json': write(out/'cases.json',b)
    if len(list((out/'wheelhouse').glob('*.whl')))!=21: raise ValueError('wheel closure')
def write(p,b):
    p.parent.mkdir(exist_ok=True,parents=True)
    with p.open('xb') as f: f.write(b)
if __name__=='__main__': setup(P(sys.argv[1]),P(sys.argv[2]) if len(sys.argv)>2 else None)
