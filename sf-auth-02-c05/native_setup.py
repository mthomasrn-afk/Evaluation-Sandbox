"""Acquire exact public runtime inputs, then populate only campaign scratch."""
import urllib.request, pathlib, zipfile, io, sys, json, shutil, subprocess
from acquire import setup, sha
P=pathlib.Path
EMBED='https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip'
EMBED_SHA='4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3'
def get(url,h,limit):
    with urllib.request.urlopen(url,timeout=30) as f:b=f.read(limit+1)
    if len(b)>limit or sha(b)!=h:raise ValueError('published dependency mismatch')
    return b
def main(root):
    root.mkdir()
    deps=root/'deps';setup(deps)
    runtime=root/'runtime';runtime.mkdir()
    with zipfile.ZipFile(io.BytesIO(get(EMBED,EMBED_SHA,16<<20))) as z:
        for n in z.namelist():
            if '/' in n or '\\' in n or ':' in n or n in ('.','..'):raise ValueError('embed member')
            (runtime/n).write_bytes(z.read(n))
    (runtime/'python312._pth').write_bytes(b'python312.zip\n.\npackages\n')
    wheels=root/'wheelhouse';wheels.mkdir()
    originals={sha(p.read_bytes()):p for p in (deps/'wheelhouse').glob('*.whl')}
    rows=json.loads(P('wheel_lock.json').read_bytes())
    lock=root/'win.lock';lock.write_text('\n'.join(f'{n}=={v} --hash=sha256:{h}' for n,v,h,url in rows))
    for n,v,h,url in rows:
        if url is None:shutil.copyfile(originals[h],wheels/originals[h].name)
        else:(wheels/url.rsplit('/',1)[1]).write_bytes(get(url,h,16<<20))
    subprocess.run([sys.executable,'-m','pip','--isolated','install','--disable-pip-version-check','--no-index','--no-compile','--only-binary=:all:','--find-links',str(wheels),'--require-hashes','--target',str(root/'installed'),'-r',str(lock)],check=True)
    shutil.copytree(root/'installed',runtime/'packages',copy_function=shutil.copyfile)
    for n in ['profiles.json','acquire.py','native_worker.py']:shutil.copyfile(n,runtime/n)
    (runtime/'deps').mkdir()
    shutil.copytree(deps/'templates',runtime/'deps'/'templates')
    for p in deps.glob('proj0072_*.py'):shutil.copyfile(p,runtime/'deps'/p.name)
    print('PASS CPython embeddable identity',EMBED_SHA,'wheel count',len(rows))
if __name__=='__main__':main(P(sys.argv[1]))
