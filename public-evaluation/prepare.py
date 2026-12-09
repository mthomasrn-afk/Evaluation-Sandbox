# SPDX-License-Identifier: MIT
"""Acquire the exact public source/toolchain and build an offline-only Rust workspace."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / "public-lock.json").read_text())
OUT = Path(sys.argv[1]).resolve()
CACHE = Path(sys.argv[2]).resolve()
OUT.mkdir(exist_ok=True)
CACHE.mkdir(exist_ok=True)
TARGET = "x86_64-unknown-linux-gnu"

def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()

def download(url, sha, path):
    start = time.monotonic()
    if not path.is_file():
        partial = path.with_suffix(path.suffix + ".pending")
        subprocess.run(["curl","--fail","--silent","--show-error","--location",
            "--proto","=https","--proto-redir","=https","--max-time","120",
            "--output",str(partial),url],check=True)
        if digest(partial) != sha:
            raise ValueError(f"unexpected public download digest: {path.name}")
        partial.replace(path)
    if digest(path) != sha:
        raise ValueError(f"mismatched cached public download: {path.name}")
    return {"name":path.name,"sha256":sha,"bytes":path.stat().st_size,
            "acquire_seconds":round(time.monotonic()-start,3)}

def safe_unpack(path, root, prefix):
    with tarfile.open(path) as tar:
        members=tar.getmembers()
        if len(members)>50000:
            raise ValueError("archive member bound")
        seen=set()
        total=0
        for m in members:
            parts=PurePosixPath(m.name).parts
            if (not parts or parts[0] != prefix or ".." in parts or m.name in seen
                    or not (m.isfile() or m.isdir()) or "\\" in m.name):
                raise ValueError(f"unsafe archive member: {m.name!r}")
            seen.add(m.name)
            total+=m.size
        if total>1_500_000_000:
            raise ValueError("archive size bound")
        tar.extractall(root,members=members,filter="data")
    return root / prefix

source=LOCK["source"]
source_file=CACHE/"upstream.tar.gz"
tool_files=[(n,x,CACHE/(n+".tar.xz")) for n,x in LOCK["rust"].items()]
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    tasks=[pool.submit(download,source["url"],source["sha256"],source_file)]
    tasks.extend(pool.submit(download,x["url"],x["sha256"],p) for _,x,p in tool_files)
    metrics=[t.result() for t in tasks]
src=safe_unpack(source_file,OUT,"sculta-"+source["commit"])
src.rename(OUT/"source")
src=OUT/"source"
if digest(src/"Cargo.lock") != source["lock_sha256"]:
    raise ValueError("unexpected Cargo.lock digest")
lock=tomllib.loads((src/"Cargo.lock").read_text())
registry=[p for p in lock["package"] if "source" in p]
assert all(p["source"]=="registry+https://github.com/rust-lang/crates.io-index" for p in registry)
assert len(registry)==LOCK["crate_count"]
vendor=OUT/"vendor"
vendor.mkdir()
def prepare_crate(p):
    key=f'{p["name"]}-{p["version"]}'
    archive=CACHE/(key+".crate")
    row=download(f'https://static.crates.io/crates/{p["name"]}/{key}.crate',p["checksum"],archive)
    product=safe_unpack(archive,vendor,key)
    files={f.relative_to(product).as_posix():digest(f) for f in product.rglob("*") if f.is_file()}
    (product/".cargo-checksum.json").write_text(json.dumps({"files":files,"package":p["checksum"]})+"\n")
    meta=tomllib.loads((product/"Cargo.toml").read_text())["package"]
    return {**row,"license":meta.get("license"),"build_script":(product/"build.rs").is_file()}
with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
    registry_rows=list(pool.map(prepare_crate,registry))
rust=OUT/"rust"
rust.mkdir()
for kind,item,path in tool_files:
    install=safe_unpack(path,OUT,f"{kind}-{LOCK['rust_version']}-{TARGET}")
    component=install/(kind+"-"+TARGET if kind=="rust-std" else kind)
    for name in ("bin","lib"):
        if (component/name).is_dir():
            shutil.copytree(component/name, rust/name, dirs_exist_ok=True)
    shutil.rmtree(install)
(OUT/"home").mkdir()
(OUT/"cargo-home").mkdir()
(OUT/"tmp").mkdir()
print("PUBLIC_INTAKE "+json.dumps({"source":source,"rust":LOCK["rust_version"],
    "toolchain":metrics,"crates":registry_rows},sort_keys=True))
