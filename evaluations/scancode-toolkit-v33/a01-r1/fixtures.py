# SPDX-License-Identifier: MIT
"""Create deterministic, wholly synthetic ScanCode evaluation inputs."""
import io, json, zipfile, tarfile, gzip, hashlib
from pathlib import Path
LICENSES={'mit':'MIT','apache':'Apache-2.0','bsd2':'BSD-2-Clause','bsd3':'BSD-3-Clause','gpl2':'GPL-2.0-only','gpl3':'GPL-3.0-only','lgpl':'LGPL-2.1-only','mpl':'MPL-2.0','dual':'MIT OR Apache-2.0'}
def create(root):
    root=Path(root);root.mkdir()
    expected={}
    def write(path,b):
        p=root/path;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(b.encode() if isinstance(b,str) else b)
    for n,lic in LICENSES.items():
        path=f'mixed/{n}.py'
        write(path,f'# Copyright (c) 2026 Synthetic Orchard Laboratory\n# SPDX-License-Identifier: {lic}\ndef sample():\n    return 17\n')
        expected[path]=lic
    write('mixed/no_declaration.py','def sample():\n    return 23\n')
    write('mixed/multi.py','# Copyright (c) 2024 Synthetic Orchard Laboratory\n# Copyright (c) 2025 Synthetic River Laboratory\n# SPDX-License-Identifier: MIT\ndef sample():\n    return 29\n')
    expected['mixed/multi.py']='MIT'
    write('python/pyproject.toml','[project]\nname = "synthetic-orchard-widget"\nversion = "1.2.3"\nlicense = "MIT"\ndependencies = ["synthetic-leaf>=2.0; sys_platform == \'win32\'", "synthetic-stem==1.0"]\n')
    write('javascript/package.json',json.dumps({'name':'synthetic-orchard-js','version':'2.3.4','license':'MIT','dependencies':{'synthetic-branch':'^3.0.0'},'optionalDependencies':{'synthetic-twig':'1.0.0'},'os':['win32','linux']},sort_keys=True)+'\n')
    write('native/debian/control','Source: synthetic-orchard-native\nSection: libs\nPriority: optional\nMaintainer: Synthetic Orchard Laboratory\nBuild-Depends: synthetic-build-dev (>= 1.0)\n\nPackage: libsynthetic-orchard1\nArchitecture: any\nDepends: synthetic-runtime (>= 2.0)\nDescription: Synthetic native library metadata\n')
    write('native/synthetic-orchard.pc','Name: synthetic-orchard\nDescription: synthetic native library\nVersion: 3.4.5\nRequires: synthetic-runtime >= 2.0\n')
    write('malformed/package.json','{"name":"synthetic-broken",')
    write('malformed/bad.zip',b'PK\x03\x04not a complete zip\n')
    write('archives/unsupported.synthetic','opaque synthetic unsupported extension\n')
    inner=io.BytesIO()
    with zipfile.ZipFile(inner,'w',zipfile.ZIP_STORED) as z:
        i=zipfile.ZipInfo('inside.py',(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;z.writestr(i,'# SPDX-License-Identifier: BSD-2-Clause\n# Copyright (c) 2026 Synthetic Orchard Laboratory\nprint(31)\n')
    outer=io.BytesIO()
    with zipfile.ZipFile(outer,'w',zipfile.ZIP_STORED) as z:
        i=zipfile.ZipInfo('inner.zip',(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;z.writestr(i,inner.getvalue())
    write('archives/outer.zip',outer.getvalue())
    t=io.BytesIO()
    with tarfile.open(fileobj=t,mode='w') as a:
        b=b'# SPDX-License-Identifier: MIT\nprint(37)\n';i=tarfile.TarInfo('tar_sample.py');i.size=len(b);i.mtime=0;a.addfile(i,io.BytesIO(b))
    gz=bytearray(gzip.compress(t.getvalue(),mtime=0));gz[9]=255;write('archives/sample.tar.gz',bytes(gz))
    return {'licenses':expected,'negative':'mixed/no_declaration.py','copyright_multi':'mixed/multi.py','packages':{'synthetic-orchard-widget':'1.2.3','synthetic-orchard-js':'2.3.4'},'dependency_names':['synthetic-leaf','synthetic-stem','synthetic-branch','synthetic-twig'],'archive_members':['inside.py','tar_sample.py'],'native_metadata':['native/debian/control','native/synthetic-orchard.pc'],'malformed':'malformed/package.json','input_sha256':{str(x.relative_to(root)).replace('\\','/'):hashlib.sha256(x.read_bytes()).hexdigest() for x in sorted(root.rglob('*')) if x.is_file()}}
if __name__=='__main__':
    import sys
    print(json.dumps(create(sys.argv[1]),sort_keys=True))
