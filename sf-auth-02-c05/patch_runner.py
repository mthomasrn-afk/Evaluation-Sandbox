"""Bind only the CP11 backend, leaving existing default behavior intact."""
from pathlib import Path
import hashlib
p=Path('cp11_runner.py');raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='ab75f439656809a85f771112bc844fbb85a7a978c86cb32ba9c758479f70d9e3'
assert raw.count(b'def run(root,catalog):')==1 and raw.count(b'digest,res=render(profile,root/')==1
p.write_bytes(raw.replace(b'def run(root,catalog):',b'def run(root,catalog,*,render_case=render):').replace(b'digest,res=render(profile,root/',b'digest,res=render_case(profile,root/'))
