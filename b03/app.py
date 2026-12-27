# SPDX-License-Identifier: MIT
"""Standalone generic runtime for a frozen, validated DSL application."""
import argparse
import csv
import io
import json
from pathlib import Path
import sqlite3
import sys
from common import *
from storage import connect,initialize,load

class Application:
    def __init__(self,s,plan):
        self.s=s;self.plan=plan
        self.ents={e["id"]:e for e in s["entities"]}
        self.fields={e:[f["id"] for f in ent["fields"]] for e,ent in self.ents.items()}
        self.fspec={e:{f["id"]:f for f in ent["fields"]} for e,ent in self.ents.items()}
        self.pk={e:ent["primary_key"] for e,ent in self.ents.items()}
        self.ops={o["name"]:o for o in s["operations"]}
        self.rules={r["id"]:r for r in s["rules"]}
        self.calcs={c["id"]:c for c in s["calculations"]}
        self.trans={t["id"]:t for t in s["transitions"]}
        self.reports={r["id"]:r for r in s["reports"]}
    def row(self,rows,e,k,reason="NOT_FOUND"):
        need(k in rows[e],reason)
        return rows[e][k]
    def evaluator(self,rows,inp):
        memo={}
        def operand(o):
            if "input" in o:return inp[o["input"]]
            if "literal" in o:return o["literal"]
            if "lookup" in o:
                e,f=o["lookup"].split(".");return self.row(rows,e,operand(o["by"]),"FOREIGN_KEY_MISSING")[f]
            if "field_bound" in o:
                e,f=o["field_bound"].split(".");return self.fspec[e][f][o["bound"]]
            n=o["calculation"]
            if n not in memo:
                for c in self.calcs[n]["cases"]:
                    if "when" not in c or pred(c["when"]):
                        memo[n]=calculate(c["operator"],[operand(v) for v in c["operands"]]);break
                else:raise Refusal("CALCULATION_UNDEFINED")
            return memo[n]
        def pred(r):
            p=r["predicate"]
            if p=="and":return all(pred(x) for x in r["operands"])
            a=operand(r["lhs"])
            if p=="foreign_key_exists":return a in rows[r["rhs"]["entity"]]
            b=operand(r["rhs"])
            # Canonical ISO date strings compare in Gregorian order.
            if p=="eq":return a==b
            if p=="neq":return a!=b
            if p=="gte":return a>=b
            if p=="lte":return a<=b
            if p=="gt":return a>b
            if p=="lt":return a<b
            raise RuntimeError("invalid predicate")
        return operand,pred
    def list_rows(self,rows,e,filters,order):
        out=[r for r in rows[e].values() if all(r[k]==v for k,v in filters.items())]
        for term in reversed(order):
            k,d=term.split(":");out.sort(key=lambda r:r[k],reverse=d=="descending")
        return out
    def validate_row(self,e,row,prospective,creating,atomic):
        key=self.pk[e];k=row[key]
        for f in self.fields[e]:check(row[f],self.fspec[e][f])
        if creating:need(k not in prospective[e],"DUPLICATE_ID_ATOMIC" if atomic else "DUPLICATE_ID")
        for f in self.fields[e]:
            if self.fspec[e][f].get("unique") and f!=key:
                need(not any(other[f]==row[f] and o!=k for o,other in prospective[e].items()),"UNIQUE_CONSTRAINT")
        for r in self.s["relationships"]:
            if r["from_entity"]==e:need(row[r["from_field"]] in prospective[r["to_entity"]],"FOREIGN_KEY_MISSING")
    def apply(self,c,e,row,creating):
        fs=self.fields[e];pk=self.pk[e]
        if creating:
            sql="INSERT INTO "+quote(e)+" ("+",".join(map(quote,fs))+") VALUES ("+",".join("?" for _ in fs)+")"
            c.execute(sql,[row[k] for k in fs])
        else:
            mutable=[k for k in fs if k!=pk]
            c.execute("UPDATE "+quote(e)+" SET "+",".join(quote(k)+"=?" for k in mutable)+" WHERE "+quote(pk)+"=?",[row[k] for k in mutable]+[row[pk]])
    def execute(self,path,name,inp):
        if name=="delete":raise Refusal("UNSUPPORTED_FEATURE")
        if name=="init":
            inputs(inp,{});initialize(path,self.s);return {"initialized":True}
        need(name in self.ops,"UNKNOWN_OPERATION")
        o=self.ops[name];p=self.plan["operations"][name];kind=o["kind"];e=o.get("entity")
        inputs(inp,{k:p["inputs"][k] for k in p["input_order"]},p["optional"],self.pk.get(e))
        return self.run_operation(path,o,p,inp)
    def run_operation(self,path,o,p,inp):
        kind=o["kind"];e=o.get("entity");mutate=kind in ("create","update","transition","named_atomic")
        need(path.is_file(),"DATA_INCOMPATIBLE")
        if any(Path(str(path)+suffix).exists() for suffix in ("-wal","-shm","-journal")):raise Refusal("DATA_INCOMPATIBLE")
        rc=connect(path,True)
        try:load(rc,self.s)
        finally:rc.close()
        c=connect(path,not mutate)
        try:
            c.execute("BEGIN IMMEDIATE" if mutate else "BEGIN")
            rows=load(c,self.s)
            operand,pred=self.evaluator(rows,inp)
            guards=list(o.get("guards",[]))
            selected=None
            if kind=="transition":
                old=self.row(rows,e,inp[self.pk[e]])
                tids=o.get("transitions",[o.get("transition")])
                offered=[self.trans[n] for n in tids]
                selected=next((t for t in offered if old[t["field"]]==t["from"] and ("requested_state" not in inp or inp["requested_state"]==t["to"])),None)
                need(selected is not None,"TRANSITION_NOT_PERMITTED")
                guards+=selected.get("guards",[])
            for g in dict.fromkeys(guards):
                rule=self.rules[g];need(pred(rule),rule["reason"])
            if kind=="retrieve":return self.row(rows,e,inp[self.pk[e]])
            if kind=="list":return self.list_rows(rows,e,inp,p["order"])
            prospective={t:dict(rs) for t,rs in rows.items()};planned=[];seen=set()
            def add(t,row,create):
                row={k:row[k] for k in self.fields[t]};k=row[self.pk[t]]
                need((t,k) not in seen,"CONFLICTING_EFFECTS")
                seen.add((t,k));self.validate_row(t,row,prospective,create,kind=="named_atomic")
                prospective[t][k]=row;planned.append((t,row,create))
            if kind=="create":
                row=dict(p["defaults"]);row.update({k:v for k,v in inp.items() if k in self.fspec[e]});add(e,row,True)
            elif kind=="update":
                row=dict(self.row(rows,e,inp[self.pk[e]]));row.update({k:inp[k] for k in o["mutable_fields"]});add(e,row,False)
            elif kind=="transition":
                row=dict(old);row[selected["field"]]=selected["to"];add(e,row,False)
            elif kind=="named_atomic":
                for a in o["atomic_effects"]:
                    t=a["entity"];pk=self.pk[t];creating=a["kind"]=="create"
                    if creating:
                        mapping=a["mapping"]
                        row={k:f["default"] for k,f in self.fspec[t].items() if "default" in f}
                        if pk in mapping:row[pk]=operand(mapping[pk])
                        check(row[pk],self.fspec[t][pk])
                    else:
                        k=operand(a["key"]);check(k,self.fspec[t][pk]);row=dict(self.row(rows,t,k));mapping=a["assignments"]
                    for f in self.fields[t]:
                        if f in mapping and f!=pk:row[f]=operand(mapping[f]);check(row[f],self.fspec[t][f])
                    add(t,row,creating)
            for t,row,create in planned:
                try:self.apply(c,t,row,create)
                except sqlite3.IntegrityError as err:
                    code=getattr(err,"sqlite_errorname","")
                    if code=="SQLITE_CONSTRAINT_PRIMARYKEY":raise Refusal("DUPLICATE_ID_ATOMIC" if kind=="named_atomic" else "DUPLICATE_ID") from err
                    if code=="SQLITE_CONSTRAINT_UNIQUE":raise Refusal("UNIQUE_CONSTRAINT") from err
                    if code=="SQLITE_CONSTRAINT_FOREIGNKEY":raise Refusal("FOREIGN_KEY_MISSING") from err
                    raise
            actual=load(c,self.s)
            result=[self.row(actual,t,row[self.pk[t]]) for t,row,_ in planned]
            output={n:result[i] for n,i in o["result"].items()} if kind=="named_atomic" else result[0]
            c.commit()
            return output
        finally:
            if c.in_transaction:c.rollback()
            c.close()
    def export(self,path,inp):
        allowed={"report","format","target","filters"}
        need(not sorted(set(inp)-allowed),"UNKNOWN_OR_PROTECTED_INPUT")
        for k in ("report","format","target"):need(k in inp,"REQUIRED_FIELD_MISSING")
        for k in ("report","format","target"):check(inp[k],{"type":"string"})
        report=inp["report"];fmt=inp["format"];target=Path(inp["target"])
        need(report in self.reports,"UNKNOWN_REPORT")
        r=self.reports[report];need(fmt in r["formats"],"UNSUPPORTED_FEATURE")
        filters=inp.get("filters",{});e=r["entity"]
        inputs(filters,{k:self.fspec[e][k] for k in r["filters"]},r["filters"])
        need(path.is_file(),"DATA_INCOMPATIBLE")
        need(not any(Path(str(path)+s).exists() for s in ("-wal","-shm","-journal")),"DATA_INCOMPATIBLE")
        c=connect(path,True)
        try:
            c.execute("BEGIN");rows=load(c,self.s);ordered=self.list_rows(rows,e,filters,self.plan["reports"][report]["order"])
        finally:c.close()
        projected=[{k:v[k] for k in r["fields"]} for v in ordered]
        if fmt=="JSON":raw=wire(projected)
        else:
            buf=io.StringIO(newline="");w=csv.writer(buf,lineterminator="\n",quoting=csv.QUOTE_MINIMAL)
            w.writerow(r["fields"])
            for row in projected:w.writerow([str(v).lower() if type(v) is bool else v for v in row.values()])
            raw=buf.getvalue().encode("utf-8")
        try:
            with target.open("xb") as f:
                try:f.write(raw)
                except BaseException:
                    f.close();target.unlink(missing_ok=True);raise
        except FileExistsError as err:raise Refusal("OUTPUT_EXISTS") from err
        return {"report":report,"format":fmt,"rows":len(projected)}

def main():
    p=argparse.ArgumentParser();p.add_argument("--db",required=True,type=Path);a=p.parse_args()
    try:
        request=parse(sys.stdin.buffer.read(1048577),"INVALID_REQUEST")
        need(type(request) is dict and set(request)=={"operation","input"} and type(request["operation"]) is str and type(request["input"]) is dict,"INVALID_REQUEST")
        root=Path(__file__).parent
        app=Application(json.loads((root/"spec.json").read_bytes()),json.loads((root/"plan.json").read_bytes()))
        result=app.export(a.db,request["input"]) if request["operation"]=="export" else app.execute(a.db,request["operation"],request["input"])
        out={"outcome":"SUCCESS","result":result};code=0
    except Refusal as e:out={"outcome":"REFUSED","reason":str(e)};code=2
    except FileExistsError:out={"outcome":"REFUSED","reason":"DATABASE_EXISTS"};code=2
    except Exception as e:
        print(type(e).__name__+": "+str(e),file=sys.stderr);out={"outcome":"REFUSED","reason":"ENVIRONMENT_FAILURE"};code=3
    sys.stdout.buffer.write(wire(out))
    return code
if __name__=="__main__":sys.exit(main())
