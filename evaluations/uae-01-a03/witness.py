"""Synthetic A03 integration-only witness of the reviewed native profiles."""
import hashlib,json,os,pathlib,platform,shutil,subprocess,sys,tarfile,tempfile,tomllib,urllib.request,zipfile
P=pathlib.Path
SYSTEM=platform.system()
PLAT=SYSTEM.lower()+"-x64"
BASE="https://raw.githubusercontent.com/mthomasrn-afk/"
SF=BASE+"Software-Factory/af47fe702d9fe83b8f1fd9fa43288355fd33fd9b/"
DF=BASE+"Design-Factory/ae31ade45f1bf3e8c8ec833dfc117a8f90a9e59e/"
def emit(check,passed=True,**kw):
    print("A03 "+json.dumps({"check":check,"pass":passed,**kw},sort_keys=True),flush=True)
    if not passed: raise RuntimeError(check)
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def hx(b):return hashlib.sha256(b).hexdigest()
def fetch(url,p):
    with urllib.request.urlopen(url,timeout=120) as f,p.open("xb") as out:shutil.copyfileobj(f,out)
    return p
def native(cmd,cwd,env,check,expect=0):
    p=subprocess.run(cmd,cwd=cwd,env=env,capture_output=True,text=True,timeout=240,errors="replace")
    out=p.stdout+"\n"+p.stderr
    emit(check,(p.returncode==0)==(expect==0),exit=p.returncode,log_sha256=hx(out.encode()),diagnostic=out[-1400:] if (p.returncode!=0 and expect==0) else "")
    return p
def files(p):
    return {x.relative_to(p).as_posix():sha(x) for x in p.rglob("*") if x.is_file() and ".mise-bins" not in x.parts}
def main():
    emit("host",SYSTEM in ("Windows","Linux") and os.environ.get("RUNNER_ARCH")=="X64" and os.environ.get("GITHUB_ACTIONS")=="true",platform=SYSTEM,image=os.environ.get("ImageOS"),image_version=os.environ.get("ImageVersion"),run=os.environ.get("GITHUB_RUN_ID"),commit=os.environ.get("GITHUB_SHA"),python=platform.python_version())
    with tempfile.TemporaryDirectory(prefix="a03 integration ") as t:
        root=P(t)
        pins=fetch(SF+"acquisition/bootstrap-pins.json",root/"pins.json")
        doc=fetch(SF+"MISE.md",root/"MISE.md")
        body=doc.read_text(encoding="utf-8").split("<!-- BEGIN BOOTSTRAP -->")[1].split("```python\n")[1].split("```")[0]
        emit("pinned bootstrap source",doc_sha256=sha(doc),pins_sha256=sha(pins),recipe_sha256=hx(body.encode()),source=SF)
        stage=root/"staging"
        cmd=[sys.executable,"-c",body,str(stage),str(pins)]
        base={k:v for k,v in os.environ.items() if not k.startswith("MISE_")}
        native(cmd+["online"],root,base,"bootstrap online")
        exe=stage/"bin"/("mise.exe" if SYSTEM=="Windows" else "mise")
        row=json.loads(pins.read_text())["platforms"][PLAT]
        before=files(stage/"bin")
        emit("verified bootstrap identities",before=={P(k).name:v["sha256"] for k,v in row["members"].items()},archive_sha256=sha(stage/row["filename"]),binaries=before)
        shutil.rmtree(stage/"bin")
        offline={**base,"HTTPS_PROXY":"http://127.0.0.1:1","HTTP_PROXY":"http://127.0.0.1:1","ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":""}
        native(cmd+["offline"],root,offline,"bootstrap verified offline fresh extraction")
        emit("bootstrap offline binary match",files(stage/"bin")==before)
        bad=root/"bad-bootstrap";bad.mkdir();(bad/row["filename"]).write_bytes(b"bad")
        native([sys.executable,"-c",body,str(bad),str(pins),"offline"],root,offline,"bootstrap corrupted cache refused",expect=1)
        emit("bootstrap negative no bin",not (bad/"bin").exists())
        ref=[("Software Factory",SF+"acquisition/mise.toml","http:factory-inspect"),("Design Factory",DF+"acquisition/mise.toml","http:task-reference")]
        if SYSTEM=="Windows":ref.append(("Evaluation Lab",None,"http:x64dbg"))
        for consumer,url,tool in ref:
            scope=root/consumer;scope.mkdir()
            profile=fetch(url,scope/"profile.toml") if url else P("acquisition/mise.toml").resolve()
            config=profile.read_text(encoding="utf-8")
            pin=tomllib.loads(config)["tools"][tool]["platforms"][PLAT]
            emit("consumer configuration",consumer=consumer,source=url or "checkout:acquisition/mise.toml",sha256=sha(profile),tool=tool)
            arc=fetch(pin["url"],scope/"reference.archive")
            emit("exact reference archive",sha(arc)==pin["checksum"].split(":")[1] and arc.stat().st_size==pin["size"],consumer=consumer,sha256=sha(arc),bytes=arc.stat().st_size,url=pin["url"])
            if pin["format"]=="zip":
                with zipfile.ZipFile(arc) as z: oracle={i.filename:hx(z.read(i)) for i in z.infolist() if not i.is_dir()}
            else:
                with tarfile.open(arc) as z: oracle={i.name.removeprefix("./"):hashlib.file_digest(z.extractfile(i),"sha256").hexdigest() for i in z.getmembers() if i.isfile()}
            env={**base,"MISE_CONFIG_DIR":str(scope/"config"),"MISE_STATE_DIR":str(scope/"state"),"MISE_YES":"1","MISE_AUTO_INSTALL":"0","MISE_SELF_UPDATE_AUTO":"0","MISE_DOWNLOAD_CACHE":"1","MISE_HTTP_RETRIES":"0","MISE_HTTP_TIMEOUT":"60","MISE_HTTP_DOWNLOAD_TIMEOUT":"120","MISE_LOCKFILE":"0","MISE_COLOR":"0","MISE_LOG_LEVEL":"info"}
            (scope/"config").mkdir(); (scope/"state").mkdir()
            def ops(label,profile_text=config,off=False,expect=0):
                work=scope/label;work.mkdir()
                (work/"mise.toml").write_text(profile_text,encoding="utf-8")
                local={**env,"MISE_DATA_DIR":str(scope/("data-"+label)),"MISE_CACHE_DIR":str(scope/("badcache" if expect else "cache")),"MISE_OFFLINE":"1" if off else "0"}
                if off:local.update({k:offline[k] for k in ("HTTPS_PROXY","HTTP_PROXY","ALL_PROXY","NO_PROXY")})
                if label=="online":
                    v=native([str(exe),"--version"],work,local,consumer+" version")
                    emit("version", "2026.12.13" in v.stdout,consumer=consumer,version=v.stdout.strip())
                native([str(exe),"trust"],work,local,consumer+" "+label+" trust")
                result=native([str(exe),"install",tool],work,local,consumer+" "+label+" install",expect)
                if expect:
                    emit("checksum rejection diagnostic","checksum" in (result.stderr+result.stdout).lower() or "sha256" in (result.stderr+result.stdout).lower(),consumer=consumer)
                    emit("wrong digest no installed target",not any(p.is_file() for p in (scope/("data-"+label)/"installs").rglob("*")),consumer=consumer)
                    return
                p=native([str(exe),"where",tool],work,local,consumer+" "+label+" where")
                installed=P(p.stdout.strip())
                observed=files(installed)
                missing=[k for k,v in oracle.items() if observed.get(k)!=v]
                emit("independent extracted files",not missing,consumer=consumer,label=label,expected=len(oracle),observed=len(observed),missing=missing[:5],oracle_sha256=hx(json.dumps(oracle,sort_keys=True).encode()))
            ops("online")
            matches=[p for p in (scope/"cache").rglob("*") if p.is_file() and p.stat().st_size==pin["size"] and sha(p)==pin["checksum"].split(":")[1]]
            emit("exact cached target archive",bool(matches),consumer=consumer,count=len(matches))
            ops("online-to-offline",off=True)
            ops("negative",profile_text=config.replace(pin["checksum"],"sha256:"+"0"*64),expect=1)
            emit("CONSUMER_COMPLETE",consumer=consumer,platform=PLAT,target_executed=False)
        emit("NATIVE_COMPLETE",platform=PLAT,private_inputs=0,ai_calls=0)
if __name__=="__main__":main()
