#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Preparation job only. Never included in worker transfers."""
from pathlib import Path
import json,base64,hashlib,sys
def ident(p):
 b=p.read_bytes();return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def dump(p,o):p.write_bytes((json.dumps(o,sort_keys=True,separators=(',',':'))+'\n').encode())
here=Path(__file__).resolve().parent;out=Path(sys.argv[1])
for unit,v in json.loads((here/'units.json').read_bytes()).items():
 d=out/unit;inp=d/'payload/inputs';inp.mkdir(parents=True)
 dump(d/'control.json',v['control']);(d/'runner.py').write_bytes((here/'runner.py').read_bytes())
 for n,b in v['inputs'].items(): (inp/n).write_bytes(base64.b64decode(b,validate=True))
 assert {p.name:ident(p) for p in inp.iterdir()}==v['control']['declared_inputs']
 dump(d/'transfer-manifest.json',{p.relative_to(d).as_posix():ident(p) for p in sorted(d.rglob('*')) if p.is_file()})
