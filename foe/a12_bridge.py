#!/usr/bin/env python3
"""SF-FOE-01 B02: fixed admitted A12 composition only; no remote dispatcher.
SPDX-License-Identifier: GPL-3.0-only
Derived DBE declaration and invocation from incumbent DSG A12 qualify.py.
"""
from __future__ import annotations
import argparse,base64,hashlib,json,os,pathlib,platform,re,shutil,stat,subprocess,sys,time,zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
BIND=HERE/"a12_pins.json"
PINS=json.loads(BIND.read_bytes());FACTORY=PINS["factory"];OPS=PINS["operations"];PROFILES=PINS["profiles"]
SCHEMA="sf-foe-01.a12-request.v1";RESULT="sf-foe-01.a12-status.v1"
MAX_JSON=16*1024*1024
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
HEX=re.compile(r"[0-9a-f]{64}\Z")
class Stop(Exception):
    def __init__(self,code,state="BLOCKED"):self.code,self.state=code,state;super().__init__(code)
def require(ok,code,state="BLOCKED"):
    if not ok:raise Stop(code,state)
def canon(o):return (json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)+"\n").encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def fileid(p):
    p=Path(p);require(p.is_file() and not p.is_symlink(),"FILE_MISSING_OR_LINK")
    before=p.stat()
    with p.open("rb") as f:h=hashlib.file_digest(f,"sha256").hexdigest()
    after=p.stat();require((before.st_size,before.st_mtime_ns,before.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino),"FILE_CHANGED")
    return {"bytes":after.st_size,"sha256":h}
def pairs(rows):
    out={}
    for k,v in rows:require(k not in out,"DUPLICATE_JSON_KEY");out[k]=v
    return out
def load_bytes(b):
    require(len(b)<=MAX_JSON,"JSON_BOUND")
    try:return json.loads(b.decode("utf-8"),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(Stop("INVALID_NUMBER")))
    except (ValueError,UnicodeError,RecursionError):raise Stop("INVALID_JSON") from None
def load(p):return load_bytes(Path(p).read_bytes())
def fields(o,names):require(type(o) is dict and set(o)==set(names.split()),"INVALID_FIELDS")
def hexval(v):return type(v) is str and bool(HEX.fullmatch(v))
def token(v):return type(v)is str and bool(ID.fullmatch(v))
def put_new(p,obj):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    # Exclusive receipt creation, no silent overwrite. An interrupted write is uncertain.
    with p.open("xb") as f:f.write(canon(obj));f.flush();os.fsync(f.fileno())
def relpath(s):
    require(type(s)is str and s and not s.startswith("/") and not any(c in s for c in "\\:\0"),"INVALID_PATH")
    require(all(x not in ("",".","..") for x in s.split("/")),"INVALID_PATH");return s
def owned(p,base):
    p=Path(p).absolute();base=Path(base).absolute()
    require(p==base or p.is_relative_to(base),"PATH_OUTSIDE_ROOT")
    require(".." not in p.parts,"PATH_ESCAPE")
    for a in [p,*p.parents]:
        if a==base.parent:break
        if a.exists() or a.is_symlink():
            require(not a.is_symlink() and not getattr(a.lstat(),"st_file_attributes",0)&0x400,"PATH_ALIAS")
    return p
def parse_request(raw,pin):
    require(hexval(pin) and sha(raw)==pin,"REQUEST_IDENTITY_MISMATCH")
    q=load_bytes(raw);fields(q,"schema mission_id operation_id attempt_id operator arm runner acquisition authority spec_override")
    require(q["schema"]==SCHEMA and q["mission_id"]=="SF-FOE-01" and q["operation_id"]=="P03-A12" and token(q["attempt_id"]) and q["operator"] in ("Sparky","Sol Instant") and q["arm"] in ("A","B") and q["runner"] in PROFILES and q["acquisition"] in ("ONLINE_PINNED","OFFLINE_PREREQUISITES"),"UNSUPPORTED_REQUEST")
    if q["authority"] is not None:
        a=q["authority"];fields(a,"release_sha256 reference")
        require(hexval(a["release_sha256"]) and token(a["reference"]),"AUTHORITY_REFERENCE_INVALID")
    if q["spec_override"] is not None:
        v=q["spec_override"];fields(v,"base64 sha256")
        require(type(v["base64"])is str and len(v["base64"])<=8192 and hexval(v["sha256"]),"SPEC_OVERRIDE_INVALID")
        try:b=base64.b64decode(v["base64"],validate=True)
        except ValueError:raise Stop("SPEC_OVERRIDE_INVALID") from None
        require(sha(b)==v["sha256"],"SPEC_OVERRIDE_PIN_MISMATCH")
    return q
def source_verify(factory,native=False):
    f=Path(factory)
    require(f.is_dir() and not f.is_symlink(),"FACTORY_MISSING")
    for r in FACTORY["source_files"]:
        p=owned(f/r["path"],f)
        require(fileid(p)=={"bytes":r["bytes"],"sha256":r["sha256"]},"FACTORY_SOURCE_IDENTITY_MISMATCH")
    if native:
        for args,expected in [(["rev-parse","HEAD"],FACTORY["commit"]),(["rev-parse","HEAD^{tree}"],FACTORY["tree"])]:
            rr=subprocess.run(["git","-C",str(f),*args],capture_output=True,text=True,timeout=15)
            require(rr.returncode==0 and rr.stdout.strip()==expected,"FACTORY_COMMIT_OR_TREE_MISMATCH")
    expected={r["path"].split("dsg/fixtures/",1)[1] for r in FACTORY["source_files"] if r["path"].startswith("dsg/fixtures/")}
    require(exact_file_tree(f/"dsg/fixtures")==expected,"FIXTURE_MEMBERSHIP_MISMATCH")
def exact_file_tree(root):
    require(root.is_dir() and not root.is_symlink(),"FILE_TREE_INVALID")
    files=set();dirs=set()
    def error(_):raise Stop("FILE_TREE_ENUMERATION_INCOMPLETE","UNCERTAIN_EXECUTION_OUTCOME")
    for d,dn,fn in os.walk(root,followlinks=False,onerror=error):
        for n in dn+fn:
            p=Path(d)/n;st=p.lstat();require(not p.is_symlink() and not getattr(st,"st_file_attributes",0)&0x400,"FILE_TREE_ALIAS")
            r=p.relative_to(root).as_posix();relpath(r)
            if stat.S_ISDIR(st.st_mode):dirs.add(r)
            else:require(stat.S_ISREG(st.st_mode),"FILE_TREE_SPECIAL");files.add(r)
    require(dirs=={str(d) for f in files for d in pathlib.PurePosixPath(f).parents if str(d)!="."},"UNEXPECTED_EMPTY_DIRECTORY")
    return files
def inputs(q,factory):
    result={r["path"].split("dsg/fixtures/",1)[1]:{"bytes":r["bytes"],"sha256":r["sha256"]} for r in FACTORY["source_files"] if r["path"].startswith("dsg/fixtures/")}
    override=q["spec_override"]
    if override:
        b=base64.b64decode(override["base64"],validate=True)
        # Support raw reserialization of same admitted synthetic requirements only.
        require(canon(load_bytes(b))==canon(load(factory/"dsg/fixtures/spec.json")),"SPEC_SEMANTICS_OUT_OF_SCOPE")
        result["spec.json"]={"bytes":len(b),"sha256":sha(b)}
    return result
def plan(q,factory):
    source_verify(factory)
    host=PROFILES[q["runner"]]["host"]
    cmd=[sys.executable,"-B",str(factory/"dsg/operate.py"),"plan","--host",host,"--operations",*OPS]
    rr=subprocess.run(cmd,capture_output=True,timeout=30)
    require(rr.returncode==0,"INCUMBENT_PLAN_REFUSED")
    # Windows Python print uses CRLF; normalize only plan transport, not input/artifact bytes.
    raw=rr.stdout.replace(b"\r\n",b"\n")
    require(sha(raw)==PROFILES[q["runner"]]["plan_sha256"],"PLAN_IDENTITY_MISMATCH")
    p=load_bytes(raw);require(p["operations"]==OPS and p["platform"]==host,"PLAN_SCOPE_MISMATCH")
    fixture=inputs(q,factory)
    stage_basis=sha(canon({"factory_commit":FACTORY["commit"],"tree":FACTORY["tree"],"plan_sha256":sha(raw),"runner":q["runner"],"binding_sha256":fileid(BIND)["sha256"]}))
    input_basis=sha(canon({"stage_basis":stage_basis,"fixtures":fixture}))
    return {"schema":"sf-foe-01.a12-plan.v1","incumbent":FACTORY["commit"],"tree":FACTORY["tree"],"native_plan":p,"native_plan_sha256":sha(raw),"fixture_identities":fixture,"stage_basis":stage_basis,"input_basis":input_basis,"native_commands":{"stage":["python","-B","factory/dsg/operate.py","stage","--root","<owned>/stage","--cache","<owned>/cache"],"build":["python","-B","proj0072_build_execution.py","--declaration","<actual>/declaration.json","--output-dir","<actual>/DBE"],"direct_argv":["python","-B","factory/dsg/build_demo.py","<owned>/stage","integrated"]},"prerequisites":["SEPARATE_COORDINATOR_EXECUTION_AUTHORITY","EXACT_CURRENT_RUNNER_AND_ZERO_COST_ROUTE","EXACT_CURRENT_INPUTS_AND_DEPS","DURABLE_EVIDENCE_READBACK"],"actual_inference":"UNKNOWN"}
def cache_check(p,cache):
    problems=[]
    for row in p["native_plan"]["runtime_build"]:
        n=row["filename"];relpath(n);path=Path(cache)/n
        if not path.is_file() or path.is_symlink():problems.append({"filename":n,"code":"MISSING_PINNED_ASSET"})
        elif fileid(path)!={"bytes":row["bytes"],"sha256":row["sha256"]}:problems.append({"filename":n,"code":"IDENTITY_MISMATCH"})
    return problems
def native_host(q,factory):
    profile=PROFILES[q["runner"]]
    require(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("GITHUB_REPOSITORY")==PINS["sandbox"]["repository"] and os.getenv("GITHUB_REPOSITORY_ID")==str(PINS["sandbox"]["repository_id"]) and os.getenv("GITHUB_REF")=="refs/heads/"+PINS["sandbox"]["branch"] and os.getenv("GITHUB_EVENT_NAME")=="workflow_dispatch","NATIVE_ROUTE_NOT_ELIGIBLE")
    require(os.getenv("RUNNER_ARCH")=="X64" and os.getenv("RUNNER_OS")==profile["runner_os"] and os.getenv("ImageOS")==profile["image"] and os.getenv("ImageVersion") and platform.python_version()==PINS["bootstrap_python"],"NATIVE_PROFILE_MISMATCH")
    require(q["authority"] is not None,"SEPARATE_AUTHORITY_MISSING")
    require(os.getenv("GITHUB_RUN_ID") and os.getenv("GITHUB_RUN_ATTEMPT") and os.getenv("GITHUB_SHA") and os.getenv("GITHUB_JOB"),"NATIVE_PROVENANCE_MISSING")
    source_verify(factory,True)
    expected_sha=os.getenv("FOE_EXPECTED_ENVELOPE_COMMIT");expected_tree=os.getenv("FOE_EXPECTED_ENVELOPE_TREE")
    require(type(expected_sha)is str and re.fullmatch(r"[0-9a-f]{40}",expected_sha) and type(expected_tree)is str and re.fullmatch(r"[0-9a-f]{40}",expected_tree) and os.getenv("GITHUB_SHA")==expected_sha,"ENVELOPE_RELEASE_PIN_MISMATCH")
    workspace=os.getenv("GITHUB_WORKSPACE");require(bool(workspace),"ENVELOPE_WORKSPACE_MISSING")
    for args,wanted in [(["rev-parse","HEAD"],expected_sha),(["rev-parse","HEAD^{tree}"],expected_tree)]:
        res=subprocess.run(["git","-C",workspace,*args],capture_output=True,text=True,timeout=15);require(res.returncode==0 and res.stdout.strip()==wanted,"ENVELOPE_TREE_OR_COMMIT_MISMATCH")
    return {"runner":q["runner"],"host":profile["host"],"image":os.getenv("ImageOS"),"image_version":os.getenv("ImageVersion"),"bootstrap_python":platform.python_version(),"repo":os.getenv("GITHUB_REPOSITORY"),"repo_id":os.getenv("GITHUB_REPOSITORY_ID"),"run":os.getenv("GITHUB_RUN_ID"),"run_attempt":os.getenv("GITHUB_RUN_ATTEMPT"),"job":os.getenv("GITHUB_JOB"),"workflow_commit":os.getenv("GITHUB_SHA"),"workflow_tree":expected_tree,"runner_name":os.getenv("RUNNER_NAME"),"runner_temp":os.getenv("RUNNER_TEMP"),"factory_root":str(factory),"bootstrap_executable":sys.executable,"factory_commit":FACTORY["commit"],"factory_tree":FACTORY["tree"],"bridge_sha256":fileid(Path(__file__))["sha256"]}
def stage_inventory(root,ignored=()):
    # Full exact readback for *attested stage reuse*, not a new lifecycle system.
    root=Path(root).absolute();rows=[];size=0;seen=set();ignored=set(ignored)
    require(root.is_dir() and not root.is_symlink(),"STAGE_MISSING")
    def error(_):raise Stop("STAGE_ENUMERATION_INCOMPLETE","UNCERTAIN_EXECUTION_OUTCOME")
    for dirpath,dirs,files in os.walk(root,followlinks=False,onerror=error):
        d=Path(dirpath)
        for name in sorted(dirs+files):
            p=d/name;rel=p.relative_to(root).as_posix()
            if d==root and name in ignored:
                if name in dirs:dirs.remove(name)
                continue
            require(len(rows)<200000,"STAGE_FILE_BOUND")
            key=rel.casefold() if os.name=="nt" else rel
            require(key not in seen,"STAGE_PATH_COLLISION");seen.add(key)
            st=p.lstat()
            if p.is_symlink():
                if name in dirs:dirs.remove(name)
                link=os.readlink(p)
                require(p.resolve().is_relative_to(root),"STAGE_EXTERNAL_LINK")
                rows.append({"path":rel,"kind":"link","target":link});continue
            require(not getattr(st,"st_file_attributes",0)&0x400,"STAGE_REPARSE_UNSUPPORTED")
            if stat.S_ISDIR(st.st_mode):rows.append({"path":rel,"kind":"directory"});continue
            require(stat.S_ISREG(st.st_mode),"STAGE_SPECIAL_OBJECT")
            size+=st.st_size;require(size<=8*1024**3,"STAGE_BYTE_BOUND")
            rows.append({"path":rel,"kind":"file","mode":stat.S_IMODE(st.st_mode),**fileid(p)})
    return sorted(rows,key=lambda r:r["path"])
def verify_stage_result(stage,p):
    r=load(stage/"stage.json");require(r["host"]==p["native_plan"]["platform"] and r["asset_count"]==len(p["native_plan"]["runtime_build"]) and r["bytes"]==p["native_plan"]["runtime_build_bytes"],"STAGE_RECEIPT_MISMATCH")
    for k in ("go","sqlc"):
        x=Path(r[k]).absolute();require(x.is_relative_to(stage) and fileid(x)==r[k+"_identity"],"STAGE_EXECUTABLE_IDENTITY")
    for k in ("datatype","cog","libcst"):
        require(type(r["python_commands"][k])is list and r["python_commands"][k],"PYTHON_COMMAND_MISSING")
        for arg in r["python_commands"][k]:
            require(Path(arg).absolute().is_relative_to(stage) and Path(arg).is_file(),"PYTHON_COMMAND_OUTSIDE_STAGE")
    require(load(stage/"acquisition-plan.json")==p["native_plan"],"STAGE_PLAN_MISMATCH")
    return r
def marker(root):
    e=root/"evidence";return e/"stage-start.json",e/"stage-receipt.json"
def completed_attempts(root):
    # All known start records must have independently readable terminal; absence
    # is uncertain, never invent an absent effect. No blind replay of failed units.
    ev=root/"evidence";out=[]
    for d in sorted(ev.glob("attempt-*")):
        require(d.is_dir() and not d.is_symlink(),"ATTEMPT_PATH_INVALID")
        sp=d/"start.json";tp=d/"terminal.json"
        require(sp.is_file() and tp.is_file(),"PRIOR_EFFECT_UNKNOWN","UNCERTAIN_EXECUTION_OUTCOME")
        s=load(sp);t=load(tp)
        require(t["start_sha256"]==fileid(sp)["sha256"] and t["attempt_id"]==s["attempt_id"],"PRIOR_TERMINAL_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
        if t["status"]=="FAILED":raise Stop("PRIOR_FAILURE_REQUIRES_RECONCILIATION","FAILED")
        require(t["status"]=="LOCAL_VERIFIED","PRIOR_OUTCOME_UNKNOWN","UNCERTAIN_EXECUTION_OUTCOME")
        # Verified historical output is read independently, not state flags alone.
        require(verify_product(d,s["attempt_id"])==t["verified_outputs"],"PRIOR_OUTPUT_CHANGED","FAILED")
        out.append(s["attempt_id"])
    require({p.name for p in root.glob("build-*") if p.is_dir()}=={"build-"+a for a in out},"UNBOUND_BUILD_ROOT","UNCERTAIN_EXECUTION_OUTCOME")
    return out
def current_stage(root,p,h,allowed=()):
    start,receipt=marker(root)
    require(start.is_file() and receipt.is_file(),"STAGE_OUTCOME_UNKNOWN","UNCERTAIN_EXECUTION_OUTCOME")
    r=load(receipt)
    require(r["start_sha256"]==fileid(start)["sha256"] and r["stage_basis"]==p["stage_basis"] and r["native_host"]==h and r["disposition"]=="STAGE_VERIFIED","STAGE_BINDING_STALE")
    require(fileid(root/"evidence/stage-inventory.json")["sha256"]==r["inventory_sha256"],"STAGE_INVENTORY_RECEIPT_MISMATCH")
    require(fileid(root/"evidence/stage.json")==r["stage_json_identity"]==fileid(root/"stage/stage.json") and fileid(root/"evidence/stage-stdout.bin")==r["stdout_identity"] and fileid(root/"evidence/stage-stderr.bin")==r["stderr_identity"],"STAGE_EVIDENCE_IDENTITY_MISMATCH")
    ignored=[f"build-{a}-{suffix}" for a in allowed for suffix in ("modcache","gocache","gopath")]
    require(stage_inventory(root/"stage",ignored)==load(root/"evidence/stage-inventory.json"),"STAGE_CURRENT_IDENTITY_MISMATCH")
    require(not cache_check(p,root/"cache"),"CACHE_CURRENT_IDENTITY_MISMATCH")
    return verify_stage_result(root/"stage",p)
def stage_once(root,q,p,h,factory):
    started=time.monotonic()
    e=root/"evidence";e.mkdir(parents=True,exist_ok=True)
    start,receipt=marker(root)
    require(not start.exists() and not receipt.exists() and not (root/"stage").exists(),"PRIOR_STAGE_EFFECT_UNKNOWN","UNCERTAIN_EXECUTION_OUTCOME")
    if (root/"cache").exists():
        # Online may fill missing inputs; never overwrite a wrong pinned archive.
        require(not any(x["code"]=="IDENTITY_MISMATCH" for x in cache_check(p,root/"cache")),"CACHE_IDENTITY_MISMATCH")
    require(q["acquisition"]=="ONLINE_PINNED","OFFLINE_FULL_STAGE_UNQUALIFIED")
    put_new(start,{"stage_basis":p["stage_basis"],"attempt_id":q["attempt_id"],"native_host":h,"authority":q["authority"],"state":"EXECUTING"})
    with (e/"stage-stdout.bin").open("xb") as out,(e/"stage-stderr.bin").open("xb") as err:
        r=subprocess.run([sys.executable,"-B",str(factory/"dsg/operate.py"),"stage","--root",str(root/"stage"),"--cache",str(root/"cache")],stdout=out,stderr=err,timeout=1800)
    if r.returncode:
        put_new(e/"stage-failure.json",{"start_sha256":fileid(start)["sha256"],"exit":r.returncode,"state":"FAILED"})
        raise Stop("INCUMBENT_STAGE_FAILED","FAILED")
    data=verify_stage_result(root/"stage",p)
    require(not cache_check(p,root/"cache"),"STAGE_CACHE_VERIFICATION_FAILED")
    put_new(e/"stage-inventory.json",stage_inventory(root/"stage"))
    for n in ("stage.json","acquisition-plan.json","mise-sqlc.toml"):
        shutil.copyfile(root/"stage"/n,e/n)
    put_new(receipt,{"disposition":"STAGE_VERIFIED","start_sha256":fileid(start)["sha256"],"stage_basis":p["stage_basis"],"native_host":h,"inventory_sha256":fileid(e/"stage-inventory.json")["sha256"],"stage_json_identity":fileid(e/"stage.json"),"cache_assets":p["native_plan"]["runtime_build"],"elapsed_ms":round((time.monotonic()-started)*1000),"stdout_identity":fileid(e/"stage-stdout.bin"),"stderr_identity":fileid(e/"stage-stderr.bin")})
    return data
def declaration(build,engine_argv,attempt,inherit):
    # Exact DBE DIRECT policy/bounds from frozen qualify.py, not new executor.
    return {"schema":"proj0072.build-execution-declaration.v1","request_id":"FOE-A12-"+attempt,"build_root":str(build),"observed_roots":[str(build)],"allowed_mutation_roots":[str(build/"out")],"network":{"policy":"DENY"},"environment":{"allowlist":inherit,"inherit":inherit,"set":{}},"bounds":{"timeout_seconds":480,"max_output_bytes":4194304,"max_snapshot_files":5000,"max_snapshot_bytes":104857600},"result_policy":{"success_exit_codes":[0],"expected_failure_exit_codes":[]},"backend":{"kind":"DIRECT","steps":[{"argv":list(map(str,engine_argv)),"cwd":".","boundary":"direct"}]}}
def verify_declaration_scope(decl,start):
    h=start["host"];cls=pathlib.PureWindowsPath if h["runner"]=="windows-2022" else pathlib.PurePosixPath
    build=cls(start["build_root"]);factory=cls(h["factory_root"]);stage=build.parent/"stage"
    require(decl.get("schema")=="proj0072.build-execution-declaration.v1" and decl.get("request_id")=="FOE-A12-"+start["attempt_id"] and decl.get("build_root")==str(build) and decl.get("observed_roots")==[str(build)] and decl.get("allowed_mutation_roots")==[str(build/"out")] and decl.get("network")=={"policy":"DENY"},"DBE_DECLARATION_SCOPE","FAILED")
    require(decl.get("backend")=={"kind":"DIRECT","steps":[{"argv":[h["bootstrap_executable"],"-B",str(factory/"dsg"/"build_demo.py"),str(stage),"integrated"],"cwd":".","boundary":"direct"}]},"DBE_DIRECT_ARGV_MISMATCH","FAILED")
    require(decl.get("result_policy")=={"success_exit_codes":[0],"expected_failure_exit_codes":[]} and decl.get("bounds")=={"timeout_seconds":480,"max_output_bytes":4194304,"max_snapshot_files":5000,"max_snapshot_bytes":104857600},"DBE_POLICY_MISMATCH","FAILED")
    env=decl.get("environment",{});allowed={"PATH","SYSTEMROOT","SystemRoot","WINDIR","COMSPEC","PATHEXT","TEMP","TMP","TMPDIR","HOME","USERPROFILE","SYSTEMDRIVE","LANG","LC_ALL","LD_LIBRARY_PATH"}
    require(type(env.get("allowlist"))is list and env.get("inherit")==env.get("allowlist") and set(env["allowlist"])<=allowed and len(env["allowlist"])==len(set(env["allowlist"])) and env.get("set")=={},"DBE_ENVIRONMENT_MISMATCH","FAILED")
def verify_product(folder,attempt,synthetic=False):
    if not synthetic:
        start=load(folder/"start.json");require(start.get("attempt_id")==attempt and start.get("host",{}).get("factory_commit")==FACTORY["commit"] and start.get("host",{}).get("factory_tree")==FACTORY["tree"],"DBE_NATIVE_PROVENANCE_MISSING","FAILED")
        verify_declaration_scope(load(folder/"declaration.json"),start)
    d=load(folder/"DBE/BUILD_RESULT.json");r=load(folder/"functional-result.json")
    require(d.get("schema")=="proj0072.build-execution-result.v1" and d.get("version")=="0.1.0" and d.get("backend")=="DIRECT" and d.get("request_id")=="FOE-A12-"+attempt and d.get("network_policy")=="DENY","DBE_RECEIPT_IDENTITY","FAILED")
    require(d.get("disposition")=="BUILD_SUCCEEDED" and d.get("exit_code")==0 and d.get("mutation_violation_count")==0 and d.get("timed_out") is False and d.get("stdout_truncated") is False and d.get("stderr_truncated") is False,"DBE_VERIFICATION_FAILED","FAILED")
    for n,k in (("STDOUT.bin","stdout_sha256"),("STDERR.bin","stderr_sha256")):
        require(fileid(folder/"DBE"/n)["sha256"]==d.get(k),"DBE_EVIDENCE_MISMATCH","FAILED")
    dd=load(folder/"DBE/DETERMINISM_DIGEST.json");material=dd.get("material")
    require(type(material)is dict and dd.get("schema")=="proj0072.build-execution-determinism-digest.v1" and sha(canon(material))==dd.get("sha256")==d.get("determinism_digest_sha256") and material.get("declaration_sha256")==sha(canon(load(folder/"declaration.json"))) and material.get("mutation_violations")==[] and all(material.get(k)==d.get(k) for k in ("backend","disposition","exit_code","timed_out","stdout_sha256","stderr_sha256")),"DBE_DETERMINISM_EVIDENCE_MISMATCH","FAILED")
    require(r.get("route")=="integrated" and r.get("result")=="PASS" and r.get("checks")==PINS["functional_checks"] and r.get("construction_model_calls")==0 and r.get("manual_generated_source_edits")==0 and r.get("deterministic_generation_operations")==4 and r.get("hand_authored_outputs")==0,"LITERAL_VERIFICATION_FAILED","FAILED")
    gen=r.get("generated");require(type(gen)is dict and sorted(gen)==PINS["output_members"],"PRODUCT_MEMBERSHIP_MISMATCH","FAILED")
    generated=folder/"generated";actual=sorted(exact_file_tree(generated))
    require(actual==PINS["output_members"],"PRODUCT_MEMBERSHIP_MISMATCH","FAILED")
    for n,v in gen.items():
        relpath(n);b=(generated/n).read_bytes();require(not (generated/n).is_symlink() and v=={"bytes":len(b),"sha256":sha(b),"normalized_lf_sha256":sha(b.replace(b"\r\n",b"\n"))},"PRODUCT_READBACK_MISMATCH","FAILED")
    return gen
def verify_dbe_extraction(archive,root):
    with zipfile.ZipFile(archive) as z:
        members={n for n in z.namelist() if not n.endswith("/")}
        require(len(members)==sum(1 for n in z.namelist() if not n.endswith("/")) and exact_file_tree(root)==members,"DBE_EXTRACTION_MEMBERSHIP")
        for n in members:
            relpath(n);require((root/n).read_bytes()==z.read(n),"DBE_EXTRACTED_MEMBER_MISMATCH")
    return len(members)
def build_once(root,q,p,h,factory):
    source_verify(factory,True)
    before=time.monotonic();prior=completed_attempts(root)
    require(q["attempt_id"] not in prior,"ATTEMPT_REUSE_REFUSED")
    current_stage(root,p,h,prior);recheck_ms=round((time.monotonic()-before)*1000)
    ev=root/"evidence"/("attempt-"+q["attempt_id"]);w=root/("build-"+q["attempt_id"])
    require(not ev.exists() and not w.exists(),"ATTEMPT_EXISTS_OR_UNCERTAIN","UNCERTAIN_EXECUTION_OUTCOME")
    # Mark start before any build mutation.
    put_new(ev/"start.json",{"attempt_id":q["attempt_id"],"mission_id":q["mission_id"],"input_basis":p["input_basis"],"stage_basis":p["stage_basis"],"host":h,"authority":q["authority"],"operator":q["operator"],"arm":q["arm"],"state":"EXECUTING","fixture_identities":p["fixture_identities"],"build_root":str(w)})
    w.mkdir();(w/"inputs").mkdir()
    for n in p["fixture_identities"]:
        dst=w/"inputs"/n;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(owned(factory/"dsg/fixtures"/n,factory),dst)
    if q["spec_override"]:(w/"inputs/spec.json").write_bytes(base64.b64decode(q["spec_override"]["base64"],validate=True))
    require({n:fileid(w/"inputs"/n) for n in p["fixture_identities"]}==p["fixture_identities"],"FIXTURE_COPY_MISMATCH")
    # Extract exact DBE product with incumbent safezip. Import only after source verification.
    sys.path.insert(0,str(factory/"dsg"));import operate
    archive=factory/"Deterministic_Build_Execution_Profile_v0.1.0.zip";engine_root=root/"dbe"
    # One fresh extracted DBE per attempt avoids marker-only cached reuse.
    engine_root=root/("dbe-"+q["attempt_id"]);operate.safezip(archive,engine_root)
    extracted_count=verify_dbe_extraction(archive,engine_root);put_new(ev/"DBE_IDENTITY.json",{"archive":fileid(archive),"verified_member_count":extracted_count})
    engine=list(engine_root.glob("*/proj0072_build_execution.py"));require(len(engine)==1,"DBE_ENTRY_ABSENT")
    inherit=[k for k in ["PATH","SYSTEMROOT","SystemRoot","WINDIR","COMSPEC","PATHEXT","TEMP","TMP","TMPDIR","HOME","USERPROFILE","SYSTEMDRIVE","LANG","LC_ALL","LD_LIBRARY_PATH"] if k in os.environ]
    if "SYSTEMROOT" in inherit and "SystemRoot" in inherit:inherit.remove("SystemRoot")
    decl=declaration(w,[sys.executable,"-B",factory/"dsg/build_demo.py",root/"stage","integrated"],q["attempt_id"],inherit);put_new(ev/"declaration.json",decl)
    started=time.monotonic()
    try:
        rc=subprocess.run([sys.executable,"-B",str(engine[0]),"--declaration",str(ev/"declaration.json"),"--output-dir",str(ev/"DBE")],cwd=w,env=operate.offline_env(),capture_output=True,timeout=540)
        (ev/"driver-stdout.bin").write_bytes(rc.stdout);(ev/"driver-stderr.bin").write_bytes(rc.stderr)
        require(rc.returncode==0,"DBE_PROCESS_FAILED","FAILED")
        receipt=load(w/"out/result.json");put_new(ev/"functional-result.json",receipt)
        require(sorted(receipt["generated"])==PINS["output_members"],"PRODUCT_MEMBERSHIP_MISMATCH","FAILED")
        for n in receipt["generated"]:
            relpath(n);src=owned(w/"out"/n,w);dst=ev/"generated"/n;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dst)
        verified=verify_product(ev,q["attempt_id"])
        # verify actual outputs still equal at original native root
        require(all(fileid(w/"out"/n)=={"bytes":v["bytes"],"sha256":v["sha256"]} for n,v in verified.items()),"ORIGINAL_OUTPUT_READBACK_FAILED","FAILED")
        status="LOCAL_VERIFIED";reason="DURABLE_CUSTODY_REQUIRED"
    except Stop as ex:verified={};status="FAILED";reason=ex.code
    put_new(ev/"terminal.json",{"attempt_id":q["attempt_id"],"start_sha256":fileid(ev/"start.json")["sha256"],"input_basis":p["input_basis"],"stage_basis":p["stage_basis"],"status":status,"reason":reason,"verified_outputs":verified,"native_host":h,"elapsed_ms":round((time.monotonic()-started)*1000),"stage_recheck_ms":recheck_ms})
    return status,ev
def fbep(q,p,stage,status,disposition,inputs_,outputs,evidence,summary):
    stages=["FBEP-0-AUTHORITY","FBEP-1-INPUTS","FBEP-2-BUILD","FBEP-3-VALIDATION","FBEP-4-ACCEPTANCE","FBEP-5-LEARNING-FOLD","FBEP-6-CLOSEOUT-CONTINUITY"]
    nxt=stages[stage+1] if stage<6 else None
    return {"schema_version":"1.0.0","pattern_id":"PROJ0072-FBEP-001","build_id":q["attempt_id"],"stage_id":stages[stage],"stage_sequence":stage,"status":status,"authority":{"project_id":"SF-FOE-01","authority_state":"RECOVERED" if q["authority"] else "BLOCKED","operation_authority_ref":q["authority"]["release_sha256"] if q["authority"] else None},"inputs":inputs_,"outputs":outputs,"evidence":evidence,"disposition":{"value":disposition,"basis":"Exact A12 bounded observation; independent acceptance held."},"resume":{"completed_stage":stages[stage] if status=="COMPLETED" else "NONE","next_stage":nxt if status=="COMPLETED" else stages[stage],"replay_required":False,"blocker":None if status=="COMPLETED" else disposition},"conversation_summary":summary}
def refs(mapping):return [{"name":k,"identity":v if type(v)is str else v["sha256"]} for k,v in sorted(mapping.items())]
def build_fbep(q,p,ev,h):
    t=load(ev/"terminal.json");ok=t["status"]=="LOCAL_VERIFIED"
    base={"external_run_ids":[h["run"]],"evidence_locators":["start.json","terminal.json"],"raw_logs_retained_external":True}
    ins=refs({"fixture_manifest":sha(canon(p["fixture_identities"])),"stage_basis":p["stage_basis"],"input_basis":p["input_basis"]})
    put_new(ev/"FBEP-0.json",fbep(q,p,0,"COMPLETED","AUTHORITY_REFERENCE_RECORDED",[],[],base,"Externally released native reference recorded; not self-issued."))
    put_new(ev/"FBEP-1.json",fbep(q,p,1,"COMPLETED","EXACT_INPUTS_VERIFIED",ins,[],base,"Actual incumbent, stage and copied fixture bindings verified."))
    put_new(ev/"FBEP-2.json",fbep(q,p,2,"COMPLETED" if ok else "FAILED_CONTAINED","LOCAL_VERIFIED" if ok else "FAILED",ins,refs(t["verified_outputs"]),base,"Observed DBE result; no independent acceptance."))
    put_new(ev/"FBEP-3.json",fbep(q,p,3,"COMPLETED" if ok else "BLOCKED","LOCAL_VERIFIED" if ok else "FAILED",ins,refs(t["verified_outputs"]),base,"Literal verifier and actual digest readback; durable external custody pending."))
    # Acceptance/learning/continuity authoritative scope remains existing workflow.
def status(q,p,evidence,verification_root=None,custody_ok=False,synthetic=False,active=None):
    """Derive state from actual evidence; no network or invocation."""
    e=Path(evidence)
    base={"schema":RESULT,"mission_id":q["mission_id"],"operation_id":q["operation_id"],"attempt_id":q["attempt_id"],"input_basis":p["input_basis"],"stage_basis":p["stage_basis"],"status":"PENDING","reason":"NO_VERIFIED_START","completed_operations":[],"verified_outputs":{},"eligible_continuation":"VERIFY_PREREQUISITES","independent_acceptance":"HOLD","synthetic_test_only":synthetic,"actual_inference":"UNKNOWN"}
    def state(s,reason,continuation="STOP_RECONCILE"):
        base.update(status=s,reason=reason,eligible_continuation=continuation);return base
    # Association precedes any effect/outcome claim. A common receipt host
    # is necessary, but cannot substitute for the requested native profile.
    bound_host=None
    def associate(h):
        nonlocal bound_host
        profile=PROFILES[q["runner"]]
        require(type(h)is dict and p["native_plan"]["platform"]==profile["host"] and
                p["native_plan"]["operations"]==OPS and
                h.get("runner")==q["runner"] and h.get("host")==profile["host"] and
                h.get("image")==profile["image"] and h.get("bootstrap_python")==PINS["bootstrap_python"],
                "ATTEMPT_HOST_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
        require(h.get("repo")==PINS["sandbox"]["repository"] and h.get("repo_id")==str(PINS["sandbox"]["repository_id"]) and
                h.get("factory_commit")==FACTORY["commit"] and h.get("factory_tree")==FACTORY["tree"],
                "ATTEMPT_HOST_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
        require(h.get("bridge_sha256")==fileid(Path(__file__))["sha256"] and all(
                type(h.get(k))is str and re.fullmatch(r"[0-9a-f]{40}",h[k]) for k in ("workflow_commit","workflow_tree")),
                "ENVELOPE_RELEASE_PIN_MISMATCH","UNCERTAIN_EXECUTION_OUTCOME")
        require(all(type(h.get(k))is str and re.fullmatch(r"[1-9][0-9]*",h[k]) for k in ("run","run_attempt")) and
                token(h.get("job")) and type(h.get("image_version"))is str and bool(h["image_version"]),
                "NATIVE_PROVENANCE_MISSING","UNCERTAIN_EXECUTION_OUTCOME")
        expected=(os.getenv("FOE_EXPECTED_ENVELOPE_COMMIT"),os.getenv("FOE_EXPECTED_ENVELOPE_TREE"))
        if not synthetic or any(expected):
            require(expected==(h["workflow_commit"],h["workflow_tree"]),
                    "ENVELOPE_RELEASE_PIN_MISMATCH","UNCERTAIN_EXECUTION_OUTCOME")
        if not synthetic:
            require(not h.get("synthetic"),"ATTEMPT_HOST_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
            if os.getenv("GITHUB_ACTIONS")=="true":
                require((os.getenv("GITHUB_RUN_ID"),os.getenv("GITHUB_RUN_ATTEMPT"),os.getenv("GITHUB_JOB"),os.getenv("GITHUB_SHA"))==
                        (h["run"],h["run_attempt"],h["job"],h["workflow_commit"]),
                        "ATTEMPT_HOST_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
        require(bound_host is None or bound_host==h,"ATTEMPT_HOST_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
        bound_host=h
    def attempt_binding(st,folder):
        require(st.get("mission_id")==q["mission_id"] and token(st.get("attempt_id")) and
                folder.name=="attempt-"+st["attempt_id"] and st.get("authority")==q["authority"] and
                st.get("operator")==q["operator"] and st.get("arm")==q["arm"],
                "UNBOUND_ATTEMPT","UNCERTAIN_EXECUTION_OUTCOME")
        associate(st.get("host"))
        require(stage_receipt.is_file() and st.get("stage_basis")==sr.get("stage_basis"),
                "STAGE_BINDING_CHANGED","UNCERTAIN_EXECUTION_OUTCOME")
    try:
        setup_start=e/"cache-setup-start.json";setup_end=e/"cache-setup-terminal.json"
        if setup_start.exists():
            require(setup_end.is_file(),"CACHE_SETUP_STARTED_NO_TERMINAL","UNCERTAIN_EXECUTION_OUTCOME")
            setup=load(setup_end);require(setup.get("start_sha256")==fileid(setup_start)["sha256"],"CACHE_SETUP_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
            ss=load(setup_start);associate(ss.get("host"))
            require(ss.get("stage_basis")==p["stage_basis"],"CACHE_SETUP_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
            if setup.get("status")=="FAILED":return state("FAILED","OBSERVED_CACHE_SETUP_FAILURE")
            require(setup.get("status")=="CACHE_SETUP_VERIFIED","CACHE_SETUP_UNKNOWN","UNCERTAIN_EXECUTION_OUTCOME")
        preflight=e/("preflight-"+q["attempt_id"]+".json")
        if preflight.is_file():
            pf=load(preflight);require(pf.get("request_identity")==sha(canon(q)) and pf.get("input_basis")==p["input_basis"] and pf.get("stage_basis")==p["stage_basis"],"PREFLIGHT_BINDING_MISMATCH")
            associate(pf.get("host"))
            if pf.get("result",{}).get("status")=="BLOCKED":
                base["observed_preflight"]=pf["result"];return state("BLOCKED",pf["result"]["reason"],"RECONCILE_ACTUAL_PREREQUISITES")
        stage_start=e/"stage-start.json";stage_receipt=e/"stage-receipt.json"
        if stage_start.exists() and not stage_receipt.is_file():
            if (e/"stage-failure.json").is_file():
                fail=load(e/"stage-failure.json")
                require(fail.get("start_sha256")==fileid(stage_start)["sha256"],"STAGE_FAILURE_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
                ss=load(stage_start);associate(ss.get("native_host"))
                require(ss.get("attempt_id")==q["attempt_id"] and ss.get("stage_basis")==p["stage_basis"] and
                        ss.get("authority")==q["authority"],"STAGE_FAILURE_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
                return state("FAILED","OBSERVED_STAGE_FAILURE")
            return state("UNCERTAIN_EXECUTION_OUTCOME","STAGE_STARTED_NO_VERIFIED_COMPLETION")
        stage_eligible=False
        if stage_receipt.is_file():
            require(not (e/"stage-failure.json").exists(),"STAGE_EVIDENCE_INVALID","UNCERTAIN_EXECUTION_OUTCOME")
            sr=load(stage_receipt)
            require(stage_start.is_file() and sr.get("start_sha256")==fileid(stage_start)["sha256"] and sr.get("disposition")=="STAGE_VERIFIED" and fileid(e/"stage-inventory.json")["sha256"]==sr.get("inventory_sha256"),"STAGE_EVIDENCE_INVALID","UNCERTAIN_EXECUTION_OUTCOME")
            ss=load(stage_start);associate(ss.get("native_host"));associate(sr.get("native_host"))
            require(token(ss.get("attempt_id")) and ss.get("authority")==q["authority"] and
                    ss.get("stage_basis")==sr.get("stage_basis"),
                    "STAGE_EVIDENCE_INVALID","UNCERTAIN_EXECUTION_OUTCOME")
            stage_eligible=sr.get("stage_basis")==p["stage_basis"]
            if stage_eligible:base["completed_operations"].append("STAGE_RECEIPT_RECORDED")
        for a in sorted(e.glob("attempt-*")):
            require((a/"start.json").is_file(),"PRIOR_STARTED_NO_COMPLETION","UNCERTAIN_EXECUTION_OUTCOME")
            if not (a/"terminal.json").is_file():
                st=load(a/"start.json");attempt_binding(st,a)
                if stage_eligible and active and active.get("attempt_id")==q["attempt_id"]==st.get("attempt_id") and active.get("start_sha256")==fileid(a/"start.json")["sha256"] and active.get("run")==st.get("host",{}).get("run") and active.get("job")==st.get("host",{}).get("job") and active.get("state")=="IN_PROGRESS" and st.get("input_basis")==p["input_basis"]:
                    return state("EXECUTING","BOUND_CURRENT_ACTIVE_OBSERVATION","WAIT_FOR_COMPLETION")
                return state("UNCERTAIN_EXECUTION_OUTCOME","PRIOR_STARTED_NO_COMPLETION")
            st=load(a/"start.json");te=load(a/"terminal.json");attempt_binding(st,a)
            require(te.get("start_sha256")==fileid(a/"start.json")["sha256"] and te.get("attempt_id")==st.get("attempt_id") and
                    te.get("stage_basis")==st.get("stage_basis") and te.get("input_basis")==st.get("input_basis"),
                    "UNBOUND_ATTEMPT","UNCERTAIN_EXECUTION_OUTCOME")
            associate(te.get("native_host"))
        folder=e/("attempt-"+q["attempt_id"])
        if (folder/"start.json").is_file():
            st=load(folder/"start.json");t=load(folder/"terminal.json")
            if st.get("input_basis")!=p["input_basis"] or t.get("input_basis")!=p["input_basis"]:
                return state("BLOCKED","INPUT_CHANGED_NEW_ATTEMPT_REQUIRED","VERIFY_UNCHANGED_STAGE_THEN_NEW_ATTEMPT" if stage_eligible else "RECONCILE_STAGE")
            require(stage_eligible and st.get("stage_basis")==p["stage_basis"] and t.get("stage_basis")==p["stage_basis"],"STAGE_BINDING_CHANGED")
            require(st.get("authority")==q["authority"] and st.get("operator")==q["operator"] and st.get("arm")==q["arm"] and st.get("fixture_identities")==p["fixture_identities"],"ATTEMPT_REQUEST_MISMATCH")
            require(st.get("attempt_id")==q["attempt_id"] and st.get("host")==t.get("native_host") and st.get("host")==sr.get("native_host"),
                    "ATTEMPT_HOST_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
            if t.get("status")=="FAILED":return state("FAILED",t.get("reason","OBSERVED_FAILURE"))
            require(t.get("status")=="LOCAL_VERIFIED","TERMINAL_UNKNOWN","UNCERTAIN_EXECUTION_OUTCOME")
            gen=verify_product(folder,q["attempt_id"],synthetic=synthetic);require(gen==t["verified_outputs"],"TERMINAL_OUTPUT_MISMATCH","FAILED")
            if verification_root is not None:
                rr=Path(verification_root);require(sorted(exact_file_tree(rr))==PINS["output_members"],"CURRENT_OUTPUT_MEMBERSHIP_MISMATCH","FAILED")
                for n,v in gen.items():require(fileid(rr/n)=={"bytes":v["bytes"],"sha256":v["sha256"]},"CURRENT_OUTPUT_READBACK_MISMATCH","FAILED")
            base["verified_outputs"]=gen;base["completed_operations"]+=["DBE_DIRECT","LITERAL_VERIFICATION","EXACT_OUTPUT_READBACK"]
            if not custody_ok:return state("BLOCKED","LOCAL_VERIFIED_DURABLE_CUSTODY_UNPROVEN","ACQUIRE_EXACT_DURABLE_READBACK")
            return state("VERIFIED_COMPLETION","EXACT_EVIDENCE_AND_DURABLE_READBACK","INDEPENDENT_ACCEPTANCE_REQUIRED")
        checkpoint=e/"checkpoint-stop.json"
        if checkpoint.is_file():
            c=load(checkpoint);require(stage_eligible and c.get("stage_receipt_sha256")==fileid(stage_receipt)["sha256"] and c.get("exit")==75 and c.get("known_no_build_effect") is True and c.get("attempt_id")==ss.get("attempt_id"),"CHECKPOINT_UNBOUND","UNCERTAIN_EXECUTION_OUTCOME")
            return state("INTERRUPTED","KNOWN_COMPLETED_STAGE_BOUNDARY","NATIVE_RECHECK_THEN_NEW_ATTEMPT")
        if stage_eligible:return state("PENDING","PRIOR_STAGE_RECEIPT_RECORDED","NATIVE_RECHECK_THEN_NEW_ATTEMPT")
        return base
    except Stop as ex:return state(ex.state,ex.code)
    except (OSError,KeyError,TypeError,ValueError,AttributeError):return state("UNCERTAIN_EXECUTION_OUTCOME","EVIDENCE_UNREADABLE_OR_INCOMPLETE")
def evidence_rows(e):
    root=Path(e)
    require(root.is_dir() and not root.is_symlink(),"EVIDENCE_ROOT_INVALID")
    rows=[]
    def error(_):raise Stop("EVIDENCE_ENUMERATION_INCOMPLETE","UNCERTAIN_EXECUTION_OUTCOME")
    for d,dirs,files in os.walk(root,followlinks=False,onerror=error):
        for nm in sorted(dirs+files):
            p=Path(d)/nm;require(not p.is_symlink() and not getattr(p.lstat(),"st_file_attributes",0)&0x400,"EVIDENCE_LINK_UNSUPPORTED")
            if p.is_file():
                n=p.relative_to(root).as_posix();relpath(n)
                if n!="MANIFEST.json":rows.append({"path":n,**fileid(p)})
    rows.sort(key=lambda r:r["path"])
    return rows
def export_evidence(e,out):
    m={"schema":"sf-foe-01.a12-native-evidence.v1","files":evidence_rows(e)}
    if (e/"MANIFEST.json").exists():require(load(e/"MANIFEST.json")==m,"EVIDENCE_MANIFEST_CONFLICT")
    else:put_new(e/"MANIFEST.json",m)
    require(not Path(out).exists(),"EVIDENCE_EXPORT_EXISTS")
    with zipfile.ZipFile(out,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for n in sorted([x["path"] for x in m["files"]]+["MANIFEST.json"]):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.compress_type=zipfile.ZIP_DEFLATED;i.external_attr=0o100644<<16;z.writestr(i,(e/n).read_bytes(),compress_type=zipfile.ZIP_DEFLATED)
    return fileid(out)
def verify_custody(e,archive,custody,custody_sha,synthetic=False):
    raw=Path(custody).read_bytes();require(sha(raw)==custody_sha,"CUSTODY_RECEIPT_PIN")
    c=load_bytes(raw);fields(c,"kind library_id archive_bytes archive_sha256 readback_ref verified_by")
    require(c["kind"]==("SYNTHETIC_TEST_ONLY" if synthetic else "LIBRARY_READBACK") and token(c["verified_by"]) and type(c["readback_ref"])is str and bool(c["readback_ref"]) and type(c["library_id"])is str and c["library_id"].startswith("libfile_"),"CUSTODY_UNVERIFIED")
    require(fileid(archive)=={"bytes":c["archive_bytes"],"sha256":c["archive_sha256"]},"DURABLE_ARCHIVE_MISMATCH")
    m=load(e/"MANIFEST.json");require(m.get("schema")=="sf-foe-01.a12-native-evidence.v1" and m.get("files")==evidence_rows(e),"MANIFEST_SCOPE_MISMATCH")
    with zipfile.ZipFile(archive) as z:
        names=z.namelist();expected=[x["path"] for x in m["files"]]+["MANIFEST.json"]
        require(len(names)==len(set(names)) and sorted(names)==sorted(expected),"ARCHIVE_MEMBERSHIP_MISMATCH")
        for n in expected:
            require(z.read(n)==(e/n).read_bytes(),"DURABLE_ARCHIVE_MEMBER_MISMATCH")
    return True
def selection(raw,pin,p):
    require(hexval(pin) and sha(raw)==pin,"SETUP_IDENTITY_MISMATCH")
    o=load_bytes(raw);fields(o,"schema setup_authority_sha256 selected_names")
    require(o["schema"]=="sf-foe-01.a12-cache-setup.v1" and hexval(o["setup_authority_sha256"]),"SETUP_AUTHORITY_MISSING")
    names=o["selected_names"];rows={r["filename"]:r for r in p["native_plan"]["runtime_build"]}
    require(type(names)is list and bool(names) and names==sorted(set(names)) and set(names)<=set(rows),"SETUP_SELECTION_OUT_OF_SCOPE")
    return o,[rows[n] for n in names]
def seed_cache(q,p,factory,root,setup,pin):
    # Separately authorized *online* setup, never invoked by offline preflight.
    h=native_host(q,factory);root=owned(root,Path(os.environ["RUNNER_TEMP"]).absolute())
    raw=Path(setup).read_bytes();o,rows=selection(raw,pin,p)
    require(q["acquisition"]=="OFFLINE_PREREQUISITES" and not (root/"stage").exists(),"SETUP_NOT_PREREQUISITE_ONLY")
    root.mkdir(parents=True,exist_ok=True);e=root/"evidence";cache=root/"cache";cache.mkdir(exist_ok=True)
    a=e/"cache-setup-start.json";end=e/"cache-setup-terminal.json"
    require(not a.exists() and not end.exists(),"PRIOR_CACHE_SETUP_EFFECT_UNKNOWN","UNCERTAIN_EXECUTION_OUTCOME")
    put_new(a,{"setup_sha256":pin,"setup_authority_sha256":o["setup_authority_sha256"],"host":h,"stage_basis":p["stage_basis"],"selected":rows})
    sys.path.insert(0,str(factory/"dsg"));import operate
    completed=[];st=time.monotonic()
    # Actual incumbent exact acquire function: no arbitrary URLs or alternative provider.
    try:
        with (e/"cache-setup.log").open("x",encoding="utf-8") as log:
            import contextlib
            with contextlib.redirect_stdout(log):
                for row in rows:
                    target=operate.acquire(cache,row,offline=False)
                    require(fileid(target)=={"bytes":row["bytes"],"sha256":row["sha256"]},"SETUP_READBACK_FAILED")
                    completed.append(row)
    except (Stop,RuntimeError):
        put_new(end,{"start_sha256":fileid(a)["sha256"],"status":"FAILED","completed":completed,"elapsed_ms":round((time.monotonic()-st)*1000),"no_stage_or_build_invoked":True});raise Stop("INCUMBENT_CACHE_SETUP_REFUSED","FAILED")
    put_new(end,{"start_sha256":fileid(a)["sha256"],"status":"CACHE_SETUP_VERIFIED","completed":completed,"elapsed_ms":round((time.monotonic()-st)*1000),"no_stage_or_build_invoked":True})
    return load(end)
def preflight_status(root,p,h):
    problem=cache_check(p,root/"cache")
    if problem:return {"status":"BLOCKED","reason":"PINNED_PREREQUISITE_MISSING_OR_WRONG","problems":problem,"no_stage_invoked":True}
    if not (root/"stage").is_dir():return {"status":"BLOCKED","reason":"OFFLINE_FULL_STAGE_UNQUALIFIED","no_stage_invoked":True}
    current_stage(root,p,h,completed_attempts(root))
    return {"status":"READY","reason":"CURRENT_STAGE_AND_CACHE_VERIFIED","no_stage_invoked":True}
def native_run(q,p,factory,root,phase,stage_pin=None):
    h=native_host(q,factory)
    # No effects outside a runner-owned named scratch root.
    tmp=Path(os.environ["RUNNER_TEMP"]).absolute();root=owned(root,tmp)
    require(root!=tmp,"OWNED_ROOT_REQUIRED")
    if phase=="preflight":
        result=preflight_status(root,p,h)
        if root.is_dir():put_new(root/"evidence"/("preflight-"+q["attempt_id"]+".json"),{"request_identity":sha(canon(q)),"host":h,"input_basis":p["input_basis"],"stage_basis":p["stage_basis"],"result":result})
        return result
    if q["acquisition"]=="OFFLINE_PREREQUISITES":
        problem=cache_check(p,root/"cache")
        if problem:return {"status":"BLOCKED","reason":"PINNED_PREREQUISITE_MISSING_OR_WRONG","problems":problem,"no_stage_invoked":True}
        require(phase=="resume","OFFLINE_FULL_STAGE_UNQUALIFIED")
    require(q["arm"] in ("A","B"),"ARM_SCOPE")
    if not root.exists():root.mkdir(parents=True,exist_ok=False)
    e=root/"evidence"
    if phase in ("all","checkpoint"):
        require(not (e/"stage-start.json").exists() and not (e/"stage-receipt.json").exists(),"STAGE_REPLAY_REFUSED","UNCERTAIN_EXECUTION_OUTCOME")
        stage_once(root,q,p,h,factory)
        if phase=="checkpoint":
            put_new(e/"checkpoint-stop.json",{"attempt_id":q["attempt_id"],"stage_receipt_sha256":fileid(e/"stage-receipt.json")["sha256"],"known_no_build_effect":True,"exit":75})
            return {"status":"INTERRUPTED","reason":"KNOWN_COMPLETED_STAGE_BOUNDARY","exit":75,"stage_receipt_sha256":fileid(e/"stage-receipt.json")["sha256"]}
    elif phase=="resume":
        require(hexval(stage_pin) and fileid(e/"stage-receipt.json")["sha256"]==stage_pin,"PRIOR_STAGE_PIN_MISSING_OR_CHANGED")
        require(q["attempt_id"]!=load(e/"stage-start.json").get("attempt_id") or not (e/"checkpoint-stop.json").exists(),"NEW_ATTEMPT_REQUIRED")
    else:raise Stop("UNSUPPORTED_PHASE")
    s,ev=build_once(root,q,p,h,factory);build_fbep(q,p,ev,h)
    out=status(q,p,e);out["stage_receipt_sha256"]=fileid(e/"stage-receipt.json")["sha256"];return out
def main():
    a=argparse.ArgumentParser();a.add_argument("command",choices=["plan","status","native","export","seed-cache"]);a.add_argument("--request");a.add_argument("--request-sha256");a.add_argument("--factory");a.add_argument("--root");a.add_argument("--phase",choices=["all","checkpoint","resume","preflight"]);a.add_argument("--artifact");a.add_argument("--custody");a.add_argument("--custody-sha256");a.add_argument("--verification-root");a.add_argument("--output");a.add_argument("--expected-stage-sha256");a.add_argument("--active");a.add_argument("--active-sha256");a.add_argument("--setup");a.add_argument("--setup-sha256");a.add_argument("--synthetic-state",action="store_true")
    x=a.parse_args()
    try:
        if x.command=="export":
            require(x.root and x.output,"EXPORT_PATH_REQUIRED")
            root=Path(x.root).absolute();out=Path(x.output).absolute();require(not out.is_relative_to(root),"EXPORT_INSIDE_EVIDENCE")
            print(canon(export_evidence(root/"evidence",out)).decode(),end="");return 0
        q=parse_request(Path(x.request).read_bytes(),x.request_sha256);p=plan(q,Path(x.factory).absolute())
        if x.command=="plan":
            if x.root and q["acquisition"]=="OFFLINE_PREREQUISITES":
                p["observed_cache_problems"]=cache_check(p,Path(x.root)/"cache");p["preflight_disposition"]="BLOCKED" if p["observed_cache_problems"] else "CACHE_PINS_PRESENT_STAGE_NOT_PROVEN"
            print(canon(p).decode(),end="");return 0
        root=Path(x.root).absolute()
        if x.command=="seed-cache":
            require(x.setup and x.setup_sha256 and not x.synthetic_state,"SETUP_REQUEST_REQUIRED")
            print(canon(seed_cache(q,p,Path(x.factory).absolute(),root,x.setup,x.setup_sha256)).decode(),end="");return 0
        if x.command=="status":
            evidence=root/"evidence";ok=False
            if any((x.artifact,x.custody,x.custody_sha256)):
                require(all((x.artifact,x.custody,x.custody_sha256)),"CUSTODY_INPUTS_INCOMPLETE")
                ok=verify_custody(evidence,Path(x.artifact),Path(x.custody),x.custody_sha256,synthetic=x.synthetic_state)
            active=None
            if x.active or x.active_sha256:
                require(x.active and hexval(x.active_sha256) and fileid(x.active)["sha256"]==x.active_sha256,"ACTIVE_OBSERVATION_PIN")
                active=load(x.active);fields(active,"attempt_id start_sha256 run job state source_ref");require(bool(active["source_ref"]),"ACTIVE_OBSERVATION_SOURCE_MISSING")
            out=status(q,p,evidence,Path(x.verification_root) if x.verification_root else None,ok,synthetic=x.synthetic_state,active=active)
        else:
            require(not x.synthetic_state,"SYNTHETIC_STATE_NO_NATIVE_EFFECT")
            out=native_run(q,p,Path(x.factory).absolute(),root,x.phase,x.expected_stage_sha256)
        print(canon(out).decode(),end="")
        if out.get("exit")==75:return 75
        # LOCAL_VERIFIED pending durable readback may return 0 only as process completion,
        # never as independent acceptance or VERIFIED_COMPLETION.
        return 0 if out.get("status") in ("READY","VERIFIED_COMPLETION") or out.get("reason")=="LOCAL_VERIFIED_DURABLE_CUSTODY_UNPROVEN" else 20
    except Stop as ex:
        print(canon({"schema":RESULT,"status":ex.state,"reason":ex.code,"eligible_continuation":"STOP_RECONCILE","actual_inference":"UNKNOWN"}).decode(),end="");return 20
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError):
        print('{"status":"UNCERTAIN_EXECUTION_OUTCOME","reason":"IO_RECEIPT_OR_PROCESS_UNKNOWN","eligible_continuation":"STOP_RECONCILE"}');return 20
if __name__=="__main__":sys.exit(main())
