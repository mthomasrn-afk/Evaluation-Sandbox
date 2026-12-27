# SPDX-License-Identifier: MIT
import sqlite3
from common import canonical,digest,quote,check,need,Refusal

def storage_projection(s):
    return {"application":s["application"]["id"],"entities":[{"id":e["id"],"primary_key":e["primary_key"],"fields":[{"id":f["id"],"type":f["type"],"unique":f.get("unique",False)} for f in e["fields"]]} for e in s["entities"]],"relationships":s["relationships"]}

def ddl(s):
    # Stored scalar types are independent of application-level constraints.
    out={"__dsg_identity":'CREATE TABLE "__dsg_identity" ("identity" TEXT NOT NULL PRIMARY KEY)'}
    for e in s["entities"]:
        columns=[]
        for f in e["fields"]:
            col=quote(f["id"])+(" INTEGER" if f["type"] in ("boolean","integer") else " TEXT")+" NOT NULL"
            if f["id"]==e["primary_key"]: col+=" PRIMARY KEY"
            elif f.get("unique"): col+=" UNIQUE"
            columns.append(col)
        for r in s["relationships"]:
            if r["from_entity"]==e["id"]:
                columns.append("FOREIGN KEY ("+quote(r["from_field"])+") REFERENCES "+quote(r["to_entity"])+" ("+quote(r["to_field"])+") ON DELETE RESTRICT")
        out[e["id"]]="CREATE TABLE "+quote(e["id"])+" ("+", ".join(columns)+")"
    return out

def storage_id(s): return digest(canonical(storage_projection(s)))

def connect(path, readonly=False):
    c=sqlite3.connect(path.resolve().as_uri()+("?mode=ro" if readonly else "?mode=rw"),uri=True,isolation_level=None,timeout=2)
    c.execute("PRAGMA foreign_keys=ON")
    return c

def initialize(path,s):
    need(not path.exists(),"DATABASE_EXISTS")
    # Reserve the path exclusively, then create in a transaction. Clean only our new file.
    with path.open("xb"): pass
    c=None
    try:
        c=connect(path)
        c.execute("PRAGMA journal_mode=DELETE")
        c.execute("BEGIN IMMEDIATE")
        for st in ddl(s).values(): c.execute(st)
        c.execute('INSERT INTO "__dsg_identity" VALUES (?)',(storage_id(s),))
        c.commit()
    except BaseException:
        if c is not None: c.rollback();c.close();c=None
        path.unlink(missing_ok=True)
        raise
    finally:
        if c is not None:c.close()

def load(c,s):
    try:
        need(c.execute("PRAGMA journal_mode").fetchone()[0].lower()=="delete","DATA_INCOMPATIBLE")
        actual=dict(c.execute("SELECT name,sql FROM sqlite_master WHERE sql IS NOT NULL"))
        need(actual==ddl(s),"DATA_INCOMPATIBLE")
        need(c.execute('SELECT identity FROM "__dsg_identity"').fetchall()==[(storage_id(s),)],"DATA_INCOMPATIBLE")
        need(c.execute("PRAGMA foreign_key_check").fetchone() is None,"DATA_INCOMPATIBLE")
        rows={}
        for e in s["entities"]:
            table=e["id"]; fs=e["fields"]; keys=[f["id"] for f in fs]; pk=e["primary_key"]
            data={}
            for vals in c.execute("SELECT "+",".join(map(quote,keys))+" FROM "+quote(table)):
                row={}
                for f,v in zip(fs,vals):
                    if f["type"]=="boolean":
                        need(type(v) is int and v in (0,1),"DATA_INCOMPATIBLE");v=bool(v)
                    check(v,f);row[f["id"]]=v
                data[row[pk]]=row
            rows[table]=data
        return rows
    except (Refusal,sqlite3.DatabaseError) as e:
        raise Refusal("DATA_INCOMPATIBLE") from e
