"""Prepare the exact, hash-locked Copier wheel closure in a fresh venv."""
import hashlib, json, pathlib, shutil, subprocess, sys, urllib.request, venv
from acquire import setup

P=pathlib.Path
ROOT=P(__file__).resolve().parent

def main():
    if sys.version_info[:3]!=(3,12,10):raise ValueError('Python 3.12.10 required')
    deps=ROOT/'deps'
    setup(deps)
    platform=sys.platform
    if platform not in ('win32','linux'):raise ValueError('only Windows and Linux')
    wheelhouse=deps/'wheelhouse'
    lock=deps/'requirements-copier-linux.lock'
    if platform=='win32':
        rows=json.loads((ROOT/'wheel_lock.json').read_bytes())
        pinned=deps/'wheelhouse-win';pinned.mkdir()
        originals={hashlib.sha256(p.read_bytes()).hexdigest():p for p in wheelhouse.glob('*.whl')}
        assert len(rows)==21
        lock=deps/'requirements-copier-win.lock'
        lock.write_text('\n'.join(f'{n}=={v} --hash=sha256:{h}' for n,v,h,url in rows),encoding='ascii')
        for n,v,h,url in rows:
            if url is None:
                p=originals[h];shutil.copyfile(p,pinned/p.name)
            else:
                with urllib.request.urlopen(url,timeout=25) as response:b=response.read((16<<20)+1)
                if len(b)>16<<20 or hashlib.sha256(b).hexdigest()!=h:raise ValueError('Windows wheel identity')
                (pinned/url.rsplit('/',1)[1]).write_bytes(b)
        wheelhouse=pinned
    env=ROOT/'.venv'
    if env.exists():raise ValueError('fresh venv required')
    venv.EnvBuilder(with_pip=True).create(env)
    py=env/('Scripts/python.exe' if platform=='win32' else 'bin/python')
    subprocess.run([str(py),'-m','pip','--isolated','install','--disable-pip-version-check','--no-index','--no-compile','--only-binary=:all:',
                    '--find-links',str(wheelhouse),'--require-hashes','-r',str(lock)],check=True)
    subprocess.run([str(py),'-m','pip','--isolated','check'],check=True)
    print(f'LOCKED_RUNTIME platform={platform} python={sys.version.split()[0]} wheels={len(list(wheelhouse.glob("*.whl")))}',flush=True)

if __name__=='__main__':main()
