"""Trusted setup before network-isolated execution; no incumbent executable is installed."""
import hashlib,json,pathlib,stat,urllib.request,zipfile,sys
P=pathlib.Path
REV='5d2dc3e940f0a739555ecb1b38b3bebe35347ef4'
URL=f'https://raw.githubusercontent.com/mthomasrn-afk/Software-Factory/{REV}/'
PINS={
'CP12_Self_Contained_Cleanroom_v0.2.1.zip':'994381677de4481f6b66964a4a1b5e45e1919cdf43ee864b014696088a8cf4ab',
'Portable_Copier_Runtime.zip':'855e77d51f7ffa93ca21719c0172242d80f76d4ba42ee09eace51b1e54dd801e',
'Qualification_Acceptance_Harness_Framework_v0.1.1.zip':'7b475d438fe509f5c3371aa51cff1072cbebc38c3bd92f59410a67dcf12d8ad6',
'Deterministic_Build_Execution_Profile_v0.1.0.zip':'f7ffd4f8d4c2444b50d287c33888b47cc433bfc794af51c9a2c168733d28e222'}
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
        manifest,= [s for s in names if P(s).name=='MANIFEST.json' and len(P(s).parts)<=2]
        prefix=manifest[:-len('MANIFEST.json')]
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
    for name in PINS:
        d=members(name,folder)
        for n,b in d.items():
            if n.startswith(('template/','wheelhouse/','proj0072_')) or n=='requirements-copier-linux.lock':
                p=out/n
                p.parent.mkdir(exist_ok=True,parents=True)
                if p.exists() and p.read_bytes()!=b: raise ValueError('cross-package lock collision '+n)
                p.write_bytes(b)
    if len(list((out/'wheelhouse').glob('*.whl')))!=21: raise ValueError('wheel closure')
if __name__=='__main__': setup(P(sys.argv[1]),P(sys.argv[2]) if len(sys.argv)>2 else None)
