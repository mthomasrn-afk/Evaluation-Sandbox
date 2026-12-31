"""Fixed A12 dispatch adapter; no dispatch API, no shell interpolation.
Only for separately released workflow_dispatch in Evaluation-Sandbox.
SPDX-License-Identifier: GPL-3.0-only
"""
from pathlib import Path
import os,sys,subprocess,json
import a12_bridge as b
def main():
    root=Path(os.environ["RUNNER_TEMP"])/"foe-a12";root.mkdir(exist_ok=False)
    ev=root/"evidence";ev.mkdir()
    factory=Path(os.environ["GITHUB_WORKSPACE"])/"factory"
    mode=os.environ["FOE_MODE"];b.require(mode in ("preflight","run","checkpoint_resume","run_resume"),"INVALID_SEQUENCE")
    requests=[]
    for name in ("FIRST","NEXT"):
        raw=os.environ.get("FOE_"+name+"_JSON","").encode();pin=os.environ.get("FOE_"+name+"_SHA","")
        if not raw and not pin:continue
        q=b.parse_request(raw,pin);b.require(q["runner"]==os.environ["FOE_RUNNER"],"RUNNER_REQUEST_MISMATCH")
        # request is already intended public-safe for separately approved dispatch.
        p=ev/(name.lower()+"-request.json");p.write_bytes(raw);requests.append((q,p,pin))
    b.require(len(requests)==(2 if mode.endswith("_resume") else 1),"SEQUENCE_REQUEST_COUNT")
    if len(requests)==2:
        first,nxt=requests[0][0],requests[1][0]
        b.require(first["attempt_id"]!=nxt["attempt_id"] and all(first[k]==nxt[k] for k in ("runner","arm","operator","authority","mission_id","operation_id")),"CONTINUATION_SCOPE_MISMATCH")
    setup=os.environ.get("FOE_SETUP_JSON","").encode();setup_pin=os.environ.get("FOE_SETUP_SHA","")
    if setup or setup_pin:
        b.require(mode=="preflight" and requests[0][0]["acquisition"]=="OFFLINE_PREREQUISITES","SETUP_SEQUENCE_SCOPE")
        sp=ev/"cache-setup-request.json";sp.write_bytes(setup)
        q,rp,rpin=requests[0];cmd=[sys.executable,"-B",str(Path(b.__file__)),"seed-cache","--request",str(rp),"--request-sha256",rpin,"--factory",str(factory),"--root",str(root),"--setup",str(sp),"--setup-sha256",setup_pin]
        setup_run=subprocess.run(cmd,capture_output=True,timeout=1800)
        (ev/"cache-setup-driver-stdout.bin").write_bytes(setup_run.stdout);(ev/"cache-setup-driver-stderr.bin").write_bytes(setup_run.stderr)
        if setup_run.returncode!=0:return 20
        b.require(json.loads(setup_run.stdout).get("status")=="CACHE_SETUP_VERIFIED","SETUP_COMPLETION_UNCERTAIN")
    phase={"preflight":"preflight","run":"all","checkpoint_resume":"checkpoint","run_resume":"all"}[mode]
    def call(label,request,phase,stage_pin=None):
        q,p,pin=request
        cmd=[sys.executable,"-B",str(Path(b.__file__)),"native","--request",str(p),"--request-sha256",pin,"--factory",str(factory),"--root",str(root),"--phase",phase]
        if stage_pin:cmd+=["--expected-stage-sha256",stage_pin]
        r=subprocess.run(cmd,capture_output=True,timeout=2400)
        (ev/(label+"-stdout.bin")).write_bytes(r.stdout);(ev/(label+"-stderr.bin")).write_bytes(r.stderr)
        b.put_new(ev/(label+"-process.json"),{"exit":r.returncode,"stdout_sha256":b.sha(r.stdout),"stderr_sha256":b.sha(r.stderr),"phase":phase,"request_sha256":pin})
        try:s=json.loads(r.stdout)
        except ValueError:s={"status":"UNCERTAIN_EXECUTION_OUTCOME"}
        print(json.dumps(s,sort_keys=True),flush=True);return r.returncode,s
    rc,res=call("first",requests[0],phase)
    if mode.endswith("_resume"):
        # Check only actual known stage or verified prior terminal. A nonzero
        # unexpected exit or absent receipt NEVER authorizes continuation.
        ok=(rc==75 and res.get("status")=="INTERRUPTED" and res.get("reason")=="KNOWN_COMPLETED_STAGE_BOUNDARY") if mode=="checkpoint_resume" else (rc==0 and res.get("reason")=="LOCAL_VERIFIED_DURABLE_CUSTODY_UNPROVEN")
        if not ok:return 20
        stage_pin=res.get("stage_receipt_sha256")
        b.require(b.hexval(stage_pin) and stage_pin==b.fileid(ev/"stage-receipt.json")["sha256"],"CONTINUATION_STAGE_PIN_MISMATCH")
        rc,res=call("next",requests[1],"resume",stage_pin)
    return rc
if __name__=="__main__":
    try:sys.exit(main())
    except (b.Stop,OSError,ValueError,KeyError,subprocess.SubprocessError) as ex:
        print(json.dumps({"status":"BLOCKED" if isinstance(ex,b.Stop) else "UNCERTAIN_EXECUTION_OUTCOME","reason":getattr(ex,"code","DRIVER_INPUT_OR_PROCESS_UNKNOWN")}));sys.exit(20)
