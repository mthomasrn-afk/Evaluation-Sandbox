import json,runpy,sys
from pathlib import Path
app,db,log=sys.argv[1:]
p=Path(app).resolve()
sys.path.insert(0,str(p.parent))
sys.argv=[str(p),'--db',db]
try:
    runpy.run_path(str(p),run_name='__main__')
finally:
    modules={name:str(Path(m.__file__).resolve()) for name,m in list(sys.modules.items()) if getattr(m,'__file__',None)}
    Path(log).write_text(json.dumps({'sys_path':sys.path,'modules':modules,'isolated':sys.flags.isolated,'no_site_user':sys.flags.no_user_site},indent=2),encoding='utf-8')
