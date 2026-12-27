# SPDX-License-Identifier: MIT
"""Exact supported schema subset and domain-neutral semantic compilation."""
import re
from common import *

TYPES={"integer","boolean","date","string","enumeration"}
KINDS={"create","retrieve","update","list","transition","named_atomic"}
PRED={"eq","neq","gte","lte","gt","lt","foreign_key_exists","and"}

def schema_validate(obj, rule, root):
    if "$ref" in rule:
        schema_validate(obj,root["$defs"][rule["$ref"].split("/")[-1]],root);return
    if "oneOf" in rule:
        count=0
        for variant in rule["oneOf"]:
            try: schema_validate(obj,variant,root);count+=1
            except Refusal: pass
        need(count==1)
    if "type" in rule:
        need(type(obj) is {"object":dict,"array":list,"string":str,"integer":int,"boolean":bool}[rule["type"]])
    if "const" in rule: need(type(obj) is type(rule["const"]) and obj==rule["const"])
    if "enum" in rule: need(any(type(obj) is type(x) and obj==x for x in rule["enum"]))
    if "pattern" in rule: need(re.fullmatch(rule["pattern"],obj) is not None)
    if isinstance(obj,str):need(rule.get("minLength",0)<=len(obj)<=rule.get("maxLength",4096))
    if type(obj) is int:need(rule.get("minimum",LO)<=obj<=rule.get("maximum",HI))
    if isinstance(obj,list):
        need(rule.get("minItems",0)<=len(obj)<=rule.get("maxItems",256))
        if "items" in rule:
            for v in obj:schema_validate(v,rule["items"],root)
    if isinstance(obj,dict):
        need(set(rule.get("required",[]))<=set(obj))
        for k,v in obj.items():
            if "propertyNames" in rule:schema_validate(k,rule["propertyNames"],root)
            if k in rule.get("properties",{}):schema_validate(v,rule["properties"][k],root)
            elif rule.get("additionalProperties",True) is False:raise Refusal("INVALID_SPECIFICATION")
            elif isinstance(rule.get("additionalProperties"),dict):schema_validate(v,rule["additionalProperties"],root)
    for r in rule.get("allOf",[]):schema_validate(obj,r,root)
    if "if" in rule:
        try:schema_validate(obj,rule["if"],root);branch="then"
        except Refusal:branch="else"
        if branch in rule:schema_validate(obj,rule[branch],root)

def unsupported(s):
    def visit(v,path=()):
        if isinstance(v,list):
            for x in v:visit(x,path+("[]",))
        elif isinstance(v,dict):
            for k in sorted(v):
                x=v[k];q=path+(k,)
                allowed=None
                if q==("entities","[]","fields","[]","type"):allowed=TYPES
                elif q==("operations","[]","kind"):allowed=KINDS
                elif q in (("calculations","[]","operator"),("calculations","[]","cases","[]","operator")):allowed=SIGNATURES
                elif k=="predicate" and (path[:2]==("rules","[]") or path[:5]==("calculations","[]","cases","[]","when")) and all(a in ("operands","[]") for a in path[(2 if path[:2]==("rules","[]") else 5):]):allowed=PRED
                if allowed is not None and isinstance(x,str) and x not in allowed:raise Refusal("UNSUPPORTED_FEATURE")
                visit(x,q)
    visit(s)

def index(seq,k="id"):
    out={}
    for x in seq:
        n=x[k];need(n not in out and not n.startswith(("sqlite_","__")))
        out[n]=x
    return out

def distinct(v):need(len(v)==len(set(v)))

def typ(f):return (f["type"],tuple(sorted(f.get("allowed_values",[]))))
def simple(t):return (t,())
def dtype(t):return {"type":t[0],**({"allowed_values":list(t[1])} if t[0]=="enumeration" else {})}
def reason(x):need(re.fullmatch("[A-Z][A-Z0-9_]*",x) is not None)

def compile_spec(s,schema):
    unsupported(s);schema_validate(s,schema,schema)
    ents=index(s["entities"]);rules=index(s["rules"]);calcs=index(s["calculations"]);trans=index(s["transitions"]);ops=index(s["operations"],"name");reports=index(s["reports"])
    need(ents and ops and not set(ops)&{"init","export","delete"})
    need(not s["application"]["id"].startswith(("sqlite_","__")))
    fields={e:index(v["fields"]) for e,v in ents.items()}
    def field(e,k):need(e in fields and k in fields[e]);return fields[e][k]
    def key(e):need(e in ents);return ents[e]["primary_key"]
    def path(p):
        es=p.split(".");need(len(es)==2);return field(*es)
    def valid(v,f):
        try:check(v,f)
        except Refusal as err:raise Refusal("INVALID_SPECIFICATION") from err
    for e,fs in fields.items():
        pk=field(e,key(e));need(pk["type"] in ("integer","string") and pk.get("unique") is True)
        for f in fs.values():
            t=f["type"]
            need(("allowed_values" in f)==(t=="enumeration"))
            if t=="enumeration":distinct(f["allowed_values"]);need(bool(f["allowed_values"]))
            need(t=="integer" or not set(f)&{"minimum","maximum","range_reason"})
            need(f.get("minimum",LO)<=f.get("maximum",HI))
            if "range_reason" in f:reason(f["range_reason"])
            if "default" in f:valid(f["default"],f)
    fkseen=set()
    for r in s["relationships"]:
        a,b=r["from_entity"],r["to_entity"];f,g=r["from_field"],r["to_field"]
        need((a,f) not in fkseen and g==key(b) and typ(field(a,f))==typ(field(b,g)));fkseen.add((a,f))
    protected=set();calc_fields=set()
    for t in trans.values():
        f=field(t["entity"],t["field"]);need(f["type"]=="enumeration" and t["from"]!=t["to"])
        valid(t["from"],f);valid(t["to"],f);protected.add((t["entity"],t["field"]))
    for o in ops.values():
        for a in o.get("atomic_effects",[]):
            if a["kind"]=="update":
                for k,v in a["assignments"].items():
                    if "calculation" in v:calc_fields.add((a["entity"],k))
    for r in rules.values():reason(r["reason"])
    signatures={}
    for c in calcs.values():
        need(bool(c["cases"]));ts=set()
        for j,case in enumerate(c["cases"]):
            need("when" in case or j==len(c["cases"])-1)
            ts.add(simple(SIGNATURES[case["operator"]][1]))
        need(len(ts)==1);signatures[c["id"]]=ts.pop()
    usedrules=set();usedcalcs=set();usedtrans=set()
    def order(e,obj):
        distinct(obj["filters"]); distinct([v.split(":")[0] for v in obj["order"]])
        for k in obj["filters"]+[v.split(":")[0] for v in obj["order"]]:field(e,k)
        seq=list(obj["order"]);pk=key(e)
        if pk not in [v.split(":")[0] for v in seq]:seq.append(pk+":ascending")
        else:need(seq[-1].split(":")[0]==pk)
        return seq
    plan={}
    for name,o in ops.items():
        kind=o["kind"];e=o.get("entity");names=o.get("inputs",[])
        defaults={};bounds={};ty={};referenced=set();localcalculations=set();active=set();deferred=[];optional=[]
        guards=list(o.get("guards",[]));distinct(guards)
        def bind(k,t,f=None):
            need(k in names)
            if k in ty:need(ty[k]==t)
            ty[k]=t;referenced.add(k)
            if f is not None:
                if k in bounds: need(bounds[k]==f or typ(bounds[k])==typ(f) and all(bounds[k].get(x)==f.get(x) for x in ("minimum","maximum","range_reason")))
                else:bounds[k]=f
        def use_operand(v,want=None):
            if "input" in v:
                k=v["input"];need(k in names);referenced.add(k)
                if want is not None:bind(k,want)
                return ty.get(k)
            if "lookup" in v:
                en,k=v["lookup"].split(".");t=typ(field(en,k));use_operand(v["by"],typ(field(en,key(en))))
            elif "field_bound" in v:
                f=path(v["field_bound"]);need(f["type"]=="integer" and v["bound"] in f);t=simple("integer")
            elif "calculation" in v:
                n=v["calculation"];need(n in calcs and n not in active);t=signatures[n]
                if n not in localcalculations:
                    active.add(n);usedcalcs.add(n)
                    for c in calcs[n]["cases"]:
                        if "when" in c:predicate(c["when"])
                        sig,_=SIGNATURES[c["operator"]]
                        for a,b in zip(c["operands"],sig or ("integer",)*len(c["operands"])): use_operand(a,simple(b))
                    active.remove(n);localcalculations.add(n)
            elif "literal" in v:
                val=v["literal"]
                if type(val) is bool:t=simple("boolean")
                elif type(val) is int:t=simple("integer")
                elif want is None:return None
                else:t=want;valid(val,dtype(t))
            else:raise Refusal("INVALID_SPECIFICATION")
            if want is not None:need(t==want)
            return t
        def predicate(r):
            p=r["predicate"]
            if p=="and":
                need(bool(r["operands"]))
                for sub in r["operands"]:predicate(sub)
                return
            a,b=r["lhs"],r["rhs"]
            if p=="foreign_key_exists":
                need(set(b)=={"entity","key"} and b["key"]==key(b["entity"]))
                use_operand(a,typ(field(b["entity"],b["key"])));return
            x=use_operand(a);y=use_operand(b)
            if x is None and y is None:deferred.append(r);return
            t=x or y
            use_operand(a,t);use_operand(b,t)
            if p not in ("eq","neq"):need(t[0] in ("integer","date","string"))
        if kind in ("retrieve","update","transition"):
            need(o["key"]==key(e));names=[key(e)]
            if kind=="update":
                m=o["mutable_fields"];distinct(m);need(bool(m))
                for k in m:need(k!=key(e) and (e,k) not in protected|calc_fields);field(e,k)
                names+=m
            if kind=="transition":
                need(("transition" in o)!=("transitions" in o))
                tids=[o["transition"]] if "transition" in o else o["transitions"];distinct(tids);need(bool(tids))
                sel=[]
                for t in tids:
                    need(t in trans and trans[t]["entity"]==e);sel.append(trans[t]);usedtrans.add(t)
                fs={t["field"] for t in sel};need(len(fs)==1);tn=next(iter(fs))
                need(len({(t["from"],t["to"]) for t in sel})==len(sel))
                if "transitions" in o:
                    need(o.get("requested_state")==tn);names+=["requested_state"]
                else:need("requested_state" not in o)
                for t in sel:
                    for g in t.get("guards",[]):
                        if g not in guards:guards.append(g)
            for k in names:
                f=field(e,tn if k=="requested_state" and kind=="transition" else k);bind(k,typ(f),f)
        elif kind=="list":
            names=list(o["filters"]);optional=names[:]
            for k in names: f=field(e,k);bind(k,typ(f),f)
        elif kind=="create":
            need(e in fields);transient=o.get("transient_inputs",[]);distinct(transient)
            need(set(transient)<=set(names) and not set(transient)&set(fields[e]))
            defaults={k:f["default"] for k,f in fields[e].items() if "default" in f}
            for k,v in o.get("defaults",{}).items():valid(v,field(e,k));defaults[k]=v
            for k in names:
                if k not in transient:
                    f=field(e,k);bind(k,typ(f),f)
            need(set(fields[e])<=set(names)|set(defaults))
        elif kind=="named_atomic":
            need(bool(o["atomic_effects"]) and bool(guards));need(bool(o["result"]))
            for i in o["result"].values():need(0<=i<len(o["atomic_effects"]))
            for a in o["atomic_effects"]:
                en=a["entity"];need(en in fields);mapping=a.get("mapping",a.get("assignments"))
                need(bool(mapping))
                if a["kind"]=="create":
                    need(set(fields[en])<=set(mapping)|{k for k,f in fields[en].items() if "default" in f})
                    need(key(en) in mapping or "default" in field(en,key(en)))
                else:
                    use_operand(a["key"],typ(field(en,key(en))))
                    if "input" in a["key"]:bind(a["key"]["input"],typ(field(en,key(en))),field(en,key(en)))
                for k in fields[en]:
                    if k not in mapping:continue
                    f=field(en,k);v=mapping[k]
                    if a["kind"]=="update":need(k!=key(en) and (en,k) not in protected)
                    use_operand(v,typ(f))
                    if "input" in v:bind(v["input"],typ(f),f)
                need(set(mapping)<=set(fields[en]))
        distinct(names)
        if "reference_date" in names:bind("reference_date",simple("date"))
        for g in guards:need(g in rules);usedrules.add(g);predicate(rules[g])
        while deferred:
            prev=len(ty);pending=deferred[:];deferred.clear()
            for r in pending:predicate(r)
            need(not deferred or len(ty)>prev)
        need(set(names)==referenced==set(ty))
        item={"inputs":{k:bounds.get(k,dtype(ty[k])) for k in names},"input_order":names,"optional":optional,"defaults":defaults}
        if kind=="list":item["order"]=order(e,o)
        plan[name]=item
    need(usedrules==set(rules) and usedcalcs==set(calcs) and usedtrans==set(trans))
    rs={}
    for n,r in reports.items():
        e=r["entity"];distinct(r["formats"]);distinct(r["fields"]);need(r["fields"] and r["formats"])
        for k in r["fields"]:field(e,k)
        rs[n]={"order":order(e,r)}
    return {"operations":plan,"reports":rs}
