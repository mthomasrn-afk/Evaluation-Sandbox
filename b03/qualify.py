# SPDX-License-Identifier: MIT
"""Engineering-only smoke witnesses. Never an independent acceptance oracle."""
import argparse,base64,hashlib,json,os,platform,shutil,sqlite3,subprocess,sys
from pathlib import Path

ROOT=Path(__file__).resolve().parent
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
def manifest(root):return {p.relative_to(root).as_posix():{"bytes":p.stat().st_size,"sha256":h(p)} for p in sorted(root.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}
def dump(p,obj):p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((json.dumps(obj,sort_keys=True,indent=2)+"\n").encode())
def req(c,reason="assertion failed"):
    if not c:raise AssertionError(reason)

class Harness:
    def __init__(self,out):
        self.out=out;out.mkdir(parents=True,exist_ok=False);self.records=[]
        self.flush()
    def flush(self):dump(self.out/"observations.json",self.records)
    def proc(self,args,input=None):
        p=subprocess.run([sys.executable,"-B",*map(str,args)],input=input,capture_output=True,timeout=60,env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1","PYTHONUTF8":"1"})
        try:result=json.loads(p.stdout)
        except ValueError:result=None
        r={"argv":[str(x) for x in args],"exit":p.returncode,"stdout":p.stdout.decode("utf-8","replace"),"stderr":p.stderr.decode("utf-8","replace"),"result":result}
        self.records.append(r);self.flush();return r
    def construct(self,spec,name,accept=True):
        out=self.out/"generated"/name;out.parent.mkdir(exist_ok=True)
        r=self.proc([ROOT/"construct.py","--spec",spec,"--out",out])
        if accept:req(r["exit"]==0 and r["result"]=={"outcome":"SUCCESS","result":{"constructed":True}},r)
        else:req(r["exit"]==2 and r["result"]["outcome"]=="REFUSED" and not out.exists(),r)
        if accept:
            m=manifest(out);dump(self.out/"filesets"/(name+".json"),m)
            req(len(m)==8,m)
        return out
    def call(self,app,db,op,inp,reason=None,expect=None,raw=None):
        before=h(db)
        r=self.proc([app/"app.py","--db",db],raw if raw is not None else json.dumps({"operation":op,"input":inp}).encode())
        r.update({"before_db_sha256":before,"after_db_sha256":h(db),"operation":op,"input":inp,"sidecars":[str(db)+i for i in ("-journal","-wal","-shm") if Path(str(db)+i).exists()]});self.flush()
        req(not r["sidecars"],r)
        if reason:
            req(r["exit"]==2 and r["result"]=={"outcome":"REFUSED","reason":reason} and before==h(db),r)
        else:
            req(r["exit"]==0 and r["result"]["outcome"]=="SUCCESS",r)
            if expect is not None:req(r["result"]["result"]==expect,r)
        return r["result"]
    def export(self,app,db,report,fmt,expected):
        target=self.out/(report+"."+fmt.lower());before=h(db)
        self.call(app,db,"export",{"report":report,"format":fmt,"target":str(target)})
        req(target.read_bytes()==expected and h(db)==before,"export exact mismatch")
        self.call(app,db,"export",{"report":report,"format":fmt,"target":str(target)},"OUTPUT_EXISTS")
        req(target.read_bytes()==expected)
    def baseA(self,app,db):
        self.call(app,db,"init",{},expect={"initialized":True})
        self.call(app,db,"create_item",{"sku":"X","label":"Synthetic"},expect={"sku":"X","label":"Synthetic","balance":0,"state":"ACTIVE"})
        self.call(app,db,"record_movement",movement("M1","X","IN",6),expect={"movement":{"movement_id":"M1","sku":"X","direction":"IN","quantity":6,"occurred_on":"2024-01-01"},"item":{"sku":"X","label":"Synthetic","balance":6,"state":"ACTIVE"}})
    def a(self,app,db):
        self.baseA(app,db)
        self.call(app,db,"record_movement",movement("M1","X","IN",1),"DUPLICATE_ID_ATOMIC")
        self.call(app,db,"record_movement",movement("M2","Y","IN",1),"FOREIGN_KEY_MISSING")
        self.call(app,db,"record_movement",movement("M2","X","OUT",7),"INSUFFICIENT_STOCK")
        self.call(app,db,"record_movement",movement("M2","X","IN",True),"TYPE_INTEGER_REQUIRED")
        self.call(app,db,"retire_item",{"sku":"X"},"NONZERO_BALANCE")
        self.call(app,db,"retrieve_item",{"sku":"X"},expect={"sku":"X","label":"Synthetic","balance":6,"state":"ACTIVE"})
        self.call(app,db,"list_movements",{},expect=[{"movement_id":"M1","sku":"X","direction":"IN","quantity":6,"occurred_on":"2024-01-01"}])
        self.export(app,db,"items","CSV",b"sku,label,balance,state\nX,Synthetic,6,ACTIVE\n")
        self.export(app,db,"items","JSON",b'[{"sku":"X","label":"Synthetic","balance":6,"state":"ACTIVE"}]\n')
        # Generated app remains independently executable; run deliberate SQLite post-write rollback injection in a separate process.
        program="""import sys,json,sqlite3
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import app
root=Path(sys.argv[1])
a=app.Application(json.loads((root/'spec.json').read_bytes()),json.loads((root/'plan.json').read_bytes()))
original=app.connect; trace=[]
def connect(path,readonly=False):
 c=original(path,readonly)
 if not readonly:
  c.set_trace_callback(trace.append)
  c.set_authorizer(lambda action,a,b,c,d: sqlite3.SQLITE_DENY if action==sqlite3.SQLITE_UPDATE and a=='item' else sqlite3.SQLITE_OK)
 return c
app.connect=connect
try:
 a.execute(Path(sys.argv[2]),'record_movement',{'movement_id':'rollback','sku':'X','direction':'IN','quantity':1,'occurred_on':'2024-01-01','reference_date':'2024-01-02'})
except sqlite3.DatabaseError as e:
 print(json.dumps({'error':type(e).__name__,'trace':trace}))
else:raise AssertionError('expected injected second-write denial')
"""
        before=h(db);r=self.proc(["-c",program,app,db]);r.update({"fault_injection_only":True,"before_db_sha256":before,"after_db_sha256":h(db)});self.flush()
        req(r["exit"]==0 and r["result"] and any(x.startswith('INSERT INTO "movement"') for x in r["result"]["trace"]) and "ROLLBACK" in r["result"]["trace"] and before==h(db),r)
        self.call(app,db,"list_movements",{},expect=[{"movement_id":"M1","sku":"X","direction":"IN","quantity":6,"occurred_on":"2024-01-01"}])
    def b(self,app,db):
        self.call(app,db,"init",{},expect={"initialized":True})
        animal={"animal_id":"A","name":"Synthetic","tag":"T1","species":"GOAT","born_on":"2020-02-29","tagged":True,"reference_date":"2024-01-02"}
        self.call(app,db,"create_animal",animal,expect={k:v for k,v in animal.items() if k!="reference_date"}|{"state":"ACTIVE"})
        row={"record_id":"R","animal_id":"A","kind":"CHECK","recorded_on":"2024-01-01","severity":2,"resolved":False,"reference_date":"2024-01-02"}
        self.call(app,db,"add_health_record",row,expect={k:v for k,v in row.items() if k!="reference_date"})
        self.call(app,db,"add_health_record",{**row,"record_id":"R2","recorded_on":"2019-01-01"},"DATE_BEFORE_PARENT_BIRTH")
        self.call(app,db,"add_health_record",{**row,"record_id":"R2","recorded_on":"2023-02-29"},"DATE_INVALID")
        self.call(app,db,"change_animal_state",{"animal_id":"A","requested_state":"QUARANTINED"})
        self.call(app,db,"change_animal_state",{"animal_id":"A","requested_state":"ARCHIVED"},"TRANSITION_NOT_PERMITTED")
        self.call(app,db,"change_animal_state",{"animal_id":"A","requested_state":"ACTIVE"})
        self.call(app,db,"update_animal_tagged",{"animal_id":"A","tagged":False})
        self.call(app,db,"resolve_health_record",{"record_id":"R","resolved":True})
        self.call(app,db,"retrieve_health_record",{"record_id":"R"},expect={k:v for k,v in row.items() if k!="reference_date"}|{"resolved":True})
        self.export(app,db,"health","CSV",b"record_id,animal_id,kind,recorded_on,severity,resolved\nR,A,CHECK,2024-01-01,2,true\n")
        self.export(app,db,"health","JSON",b'[{"record_id":"R","animal_id":"A","kind":"CHECK","recorded_on":"2024-01-01","severity":2,"resolved":true}]\n')
def movement(mid,sku,direction,quantity):
    return {"movement_id":mid,"sku":sku,"direction":direction,"quantity":quantity,"occurred_on":"2024-01-01","reference_date":"2024-01-02"}

def main():
    p=argparse.ArgumentParser();p.add_argument("--gate",choices=("G1","G2-G5"),required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    harn=Harness(a.out)
    dump(a.out/"runtime.json",{"python":sys.version,"architecture":platform.machine(),"platform":platform.platform(),"sqlite":sqlite3.sqlite_version,"executable_sha256":h(Path(sys.executable)),"implementation":platform.python_implementation(),"runner_os":os.environ.get("RUNNER_OS"),"image_os":os.environ.get("ImageOS"),"image_version":os.environ.get("ImageVersion"),"github_sha":os.environ.get("GITHUB_SHA"),"run_id":os.environ.get("GITHUB_RUN_ID")})
    req(sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ("amd64","x86_64"))
    ids=json.loads((ROOT/"input-identities.json").read_bytes())
    checks=[]
    for name,ident in ids.items():
        src=ROOT/name.removeprefix("ENGINEERING/")
        raw=src.read_bytes() if src.is_file() else base64.b64decode(Path(str(src)+".b64").read_bytes(),validate=True)
        observed={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        req(observed==ident,(name,observed,ident))
        checks.append({"name":name,**observed})
    dump(a.out/"G0.json",checks)
    dump(a.out/"source_manifest.json",manifest(ROOT))
    spec=ROOT/"specs"
    if a.gate=="G1":
        app=harn.construct(spec/"A.json","vertical_slice")
        harn.a(app,a.out/"slice.sqlite")
        dump(a.out/"gate_result.json",{"gate":"G1","result":"PASS"})
        return
    # G2: all supplied negative fixtures, including exact invalid UTF-8 bytes.
    negative=a.out/"negative_inputs";negative.mkdir()
    for name in [f"N{i:02}.json" for i in range(1,13)]+["N02_minimal.json"]:
        src=ROOT/"negative"/name
        if not src.is_file():
            src=negative/name;src.write_bytes(base64.b64decode((ROOT/"negative"/(name+".b64")).read_bytes(),validate=True))
        harn.construct(src,src.stem,False)
    dump(a.out/"G2.json",{"result":"PASS","refusals":13,"classification":"actual observations, independent adjudication pending"})
    for n in ("A","B"):
        one=harn.construct(spec/(n+".json"),n+"_first")
        two=harn.construct(spec/(n+".json"),n+"_repeat")
        req(manifest(one)==manifest(two),"repeat identity mismatch")
    harn.a(a.out/"generated/A_first",a.out/"A.sqlite")
    harn.b(a.out/"generated/B_first",a.out/"B.sqlite")
    dump(a.out/"G3.json",{"result":"PASS","repeat_identity":True,"smoke_only":True})
    compat=harn.construct(spec/"A_compatible.json","A_compatible")
    incompat=harn.construct(spec/"A_incompatible.json","A_incompatible")
    db=a.out/"maintenance.sqlite";old=a.out/"generated/A_first";harn.baseA(old,db)
    harn.call(old,db,"record_movement",movement("M2","X","IN",11),"QUANTITY_OUT_OF_RANGE")
    before=h(db);harn.call(compat,db,"retrieve_item",{"sku":"X"},expect={"sku":"X","label":"Synthetic","balance":6,"state":"ACTIVE"});req(h(db)==before)
    harn.call(compat,db,"record_movement",movement("M2","X","IN",11),expect={"movement":{"movement_id":"M2","sku":"X","direction":"IN","quantity":11,"occurred_on":"2024-01-01"},"item":{"sku":"X","label":"Synthetic","balance":17,"state":"ACTIVE"}})
    harn.call(incompat,db,"retrieve_item",{"sku":"X"},"DATA_INCOMPATIBLE")
    harn.call(incompat,db,"create_item",{"sku":"Y","label":"Synthetic"},"DATA_INCOMPATIBLE")
    dump(a.out/"G4.json",{"result":"PASS","compatibility":"existing rows preserved, relaxed bound accepted","incompatible":"read and write refused closed hash unchanged"})
    dump(a.out/"gate_result.json",{"gate":"G2-G5","result":"PASS","source_sha256_manifest":h(a.out/"source_manifest.json")})
if __name__=="__main__":main()
