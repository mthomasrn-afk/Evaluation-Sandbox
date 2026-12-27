# SPDX-License-Identifier: MIT
"""Strict interchange, scalar validation, and deterministic identities."""
import datetime as dt
import hashlib
import json
import re

LO, HI = -(2**63), 2**63-1

class Refusal(Exception):
    pass

def need(ok, reason="INVALID_SPECIFICATION"):
    if not ok:
        raise Refusal(reason)

def canonical(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))+"\n").encode("utf-8")

def wire(obj):
    return (json.dumps(obj, ensure_ascii=False, separators=(",", ":"))+"\n").encode("utf-8")

def digest(b):
    return hashlib.sha256(b).hexdigest()

def parse(raw, reason="INVALID_SPECIFICATION"):
    def pair(items):
        d={}
        for k,v in items:
            need(k not in d,reason)
            d[k]=v
        return d
    def bad(_):
        raise Refusal(reason)
    def visit(v, level=0):
        need(level<=32,reason)
        if isinstance(v,str):
            need(len(v)<=4096 and "\0" not in v and not any(0xd800<=ord(c)<=0xdfff for c in v),reason)
        elif type(v) is int:
            need(LO<=v<=HI,reason)
        elif type(v) is bool:
            pass
        elif isinstance(v, list):
            need(len(v)<=256,reason)
            for x in v: visit(x,level+1)
        elif isinstance(v,dict):
            for k,x in v.items(): visit(k,level+1);visit(x,level+1)
        else: raise Refusal(reason)
    try:
        need(len(raw)<=1048576 and not raw.startswith(b"\xef\xbb\xbf"),reason)
        obj=json.loads(raw.decode("utf-8","strict"),object_pairs_hook=pair,parse_float=bad,parse_constant=bad)
        visit(obj)
        return obj
    except (UnicodeError,ValueError,RecursionError) as e:
        raise Refusal(reason) from e

def date(v):
    need(isinstance(v,str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",v),"DATE_INVALID")
    try: return dt.date.fromisoformat(v)
    except ValueError as e: raise Refusal("DATE_INVALID") from e

def check(v,f):
    t=f["type"]
    if t=="integer":
        need(type(v) is int,"TYPE_INTEGER_REQUIRED")
        need(LO<=v<=HI and f.get("minimum",LO)<=v<=f.get("maximum",HI),f.get("range_reason","RANGE_INVALID"))
    elif t=="boolean":
        need(type(v) is bool,"TYPE_BOOLEAN_REQUIRED")
    elif t=="date": date(v)
    elif t=="enumeration":
        need(type(v) is str and v in f["allowed_values"],"ENUM_INVALID")
    else:
        need(type(v) is str and bool(v),"TYPE_STRING_REQUIRED")
    if isinstance(v,str):
        need(len(v)<=4096 and "\0" not in v and not any(0xd800<=ord(c)<=0xdfff for c in v),"TYPE_STRING_REQUIRED")
    return v

def quote(s):
    return '"'+s.replace('"','""')+'"'

def inputs(actual, fields, optional=(), key=None):
    need(type(actual) is dict,"INVALID_REQUEST")
    unknown=sorted(set(actual)-set(fields))
    if unknown:
        raise Refusal("IMMUTABLE_PRIMARY_KEY_OR_UNKNOWN_INPUT" if key and unknown[0]=="new_"+key else "UNKNOWN_OR_PROTECTED_INPUT")
    for k in fields: need(k in actual or k in optional,"REQUIRED_FIELD_MISSING")
    for k,f in fields.items():
        if k in actual: check(actual[k],f)

SIGNATURES={
    "integer_add":(("integer","integer"),"integer"),"integer_subtract":(("integer","integer"),"integer"),
    "integer_sum":(None,"integer"),"date_add_days":(("date","integer"),"date"),
    "date_subtract_days":(("date","integer"),"date"),"elapsed_days":(("date","date"),"integer"),
    "date_compare":(("date","date"),"integer"),"due_status":(("date","date"),"boolean")
}
def calculate(op, args):
    def i64(v): need(LO<=v<=HI,"CALCULATION_OVERFLOW");return v
    try:
        if op=="integer_add": return i64(args[0]+args[1])
        if op=="integer_subtract": return i64(args[0]-args[1])
        if op=="integer_sum":
            out=0
            for v in args: out=i64(out+v)
            return out
        a=date(args[0])
        if op in ("date_add_days","date_subtract_days"):
            need(-36600<=args[1]<=36600,"CALCULATION_OVERFLOW")
            return (a+dt.timedelta(days=args[1] if op=="date_add_days" else -args[1])).isoformat()
        b=date(args[1])
        if op=="elapsed_days": return (a-b).days
        if op=="date_compare": return (a>b)-(a<b)
        if op=="due_status": return a<=b
    except (OverflowError,ValueError) as e: raise Refusal("CALCULATION_OVERFLOW") from e
    raise RuntimeError("unvalidated operator")
