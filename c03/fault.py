import sys,sqlite3,runpy,json
from pathlib import Path
app,db,log,inject=sys.argv[1:]
orig=sqlite3.connect
events=[]
def wrapped(*a,**kw):
    c=orig(*a,**kw)
    seen=False
    def trace(sql):
        nonlocal seen
        events.append({'trace':sql,'in_transaction':c.in_transaction})
        if sql.upper().startswith('INSERT INTO "SERVICE"'):seen=True
    def auth(code,a,b,d,src):
        deny=code==sqlite3.SQLITE_UPDATE and a=='asset' and seen and inject=='yes'
        events.append({'code':code,'table':a,'column':b,'in_transaction':c.in_transaction,'insert_seen':seen,'denied':deny})
        return sqlite3.SQLITE_DENY if deny else sqlite3.SQLITE_OK
    c.set_trace_callback(trace);c.set_authorizer(auth)
    return c
sqlite3.connect=wrapped
sys.path.insert(0,str(Path(app).parent));sys.argv=[app,'--db',db]
try:runpy.run_path(app,run_name='__main__')
finally:Path(log).write_text(json.dumps(events,indent=2),encoding='utf-8')
