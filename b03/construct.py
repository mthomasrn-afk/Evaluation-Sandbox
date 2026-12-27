# SPDX-License-Identifier: MIT
"""Validate a data-only spec, then generate a standalone deterministic fileset."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from common import *
from storage import ddl,storage_id
from validation import compile_spec

ROOT=Path(__file__).resolve().parent
def construct(spec,out):
    need(not out.exists(),"OUTPUT_EXISTS")
    source=spec.read_bytes()
    s=parse(source);schema=json.loads((ROOT/"contract.schema.json").read_bytes())
    try:plan=compile_spec(s,schema)
    except (KeyError,ValueError,TypeError,IndexError,AttributeError) as e:raise Refusal("INVALID_SPECIFICATION") from e
    parent=out.parent
    tmp=Path(tempfile.mkdtemp(prefix=".dsg-",dir=parent))
    try:
        for name in ("app.py","common.py","storage.py","LICENSE"):
            (tmp/name).write_bytes((ROOT/name).read_bytes())
        (tmp/"spec.json").write_bytes(canonical(s))
        (tmp/"plan.json").write_bytes(canonical(plan))
        (tmp/"schema.sql").write_bytes((";\n".join(ddl(s).values())+";\n").encode())
        (tmp/"identity.json").write_bytes(canonical({"contract_version":"0.1.0","spec_sha256":digest(canonical(s)),"storage_identity":storage_id(s),"application":s["application"]}))
        need(not out.exists(),"OUTPUT_EXISTS")
        os.rename(tmp,out)
    finally:
        if tmp.exists():shutil.rmtree(tmp)

def main():
    p=argparse.ArgumentParser();p.add_argument("--spec",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    try:construct(a.spec,a.out);out={"outcome":"SUCCESS","result":{"constructed":True}};code=0
    except Refusal as e:out={"outcome":"REFUSED","reason":str(e)};code=2
    except Exception as e:print(type(e).__name__+": "+str(e),file=sys.stderr);out={"outcome":"REFUSED","reason":"CONSTRUCTION_FAILURE"};code=3
    sys.stdout.buffer.write(wire(out));return code
if __name__=="__main__":sys.exit(main())
