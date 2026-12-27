from contextlib import closing
import base64,hashlib,json,os,platform,runpy,shutil,sqlite3,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
ENGINE=ROOT.parent/'b03'
OUT=ROOT.parent/'b05-evidence'
OUT.mkdir(exist_ok=True)
def write(p,x):p.write_text(json.dumps(x,indent=2,ensure_ascii=True),encoding='utf-8')
def ident(p):
    b=p.read_bytes();return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def tree(p):return {str(x.relative_to(p)).replace(os.sep,'/'):ident(x) for x in sorted(p.rglob('*')) if x.is_file()}
def load(p):return json.loads(p.read_bytes())
def b64(b):return base64.b64encode(b).decode()
def call(argv,cwd,req=None):
    raw=None if req is None else json.dumps(req,separators=(',',':')).encode()
    proc=subprocess.run([sys.executable,'-I','-B',*map(str,argv)],cwd=cwd,input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45,check=False)
    out={'exit':proc.returncode,'stdout_b64':b64(proc.stdout),'stderr_b64':b64(proc.stderr),'request':req}
    try:out['structured']=json.loads(proc.stdout)
    except Exception:pass
    return out
launch="import runpy,sys; p=sys.argv[1];sys.path.insert(0,str(__import__('pathlib').Path(p).parent));sys.argv=sys.argv[1:];runpy.run_path(p,run_name='__main__')"
def construct(spec,out):
    out.parent.mkdir(parents=True,exist_ok=True)
    obs=call(['-c',launch,ENGINE/'construct.py','--spec',spec,'--out',out],out.parent)
    obs['files']=tree(out);obs['output_exists']=out.exists()
    obs['target_parent_files']=tree(out.parent)
    return obs
def snap(db):
    if not db.exists():return {'exists':False}
    result={'exists':True,**ident(db),'sidecars':{s:Path(str(db)+s).exists() for s in ['-wal','-shm','-journal']}}
    try:
        with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as c:
            result['schema']=c.execute('SELECT name,sql FROM sqlite_master ORDER BY name').fetchall()
            result['integrity']=c.execute('pragma integrity_check').fetchall()
            result['foreign_keys']=c.execute('pragma foreign_key_check').fetchall()
            result['tables']={}
            for name,sql in result['schema']:
                if sql and sql.startswith('CREATE TABLE'):
                    q='"'+name.replace('"','""')+'"';cur=c.execute('SELECT * FROM '+q+' ORDER BY 1')
                    result['tables'][name]={'columns':[x[0] for x in cur.description],'rows':[[{'type':type(v).__name__,'value':v} for v in row] for row in cur]}
    except Exception as e:result['inspection_error']=repr(e)
    result['after_readback']=ident(db)
    return result
def appcase(app,db,req,cwd=None,extra=None):
    cwd=cwd or db.parent;cwd.mkdir(parents=True,exist_ok=True)
    pre=snap(db);inp=req['input'];target=cwd/inp['target'] if req['operation']=='export' and 'target' in inp else None
    def exp():return {'exists':False} if target is None or not target.exists() else {**ident(target),'content_b64':b64(target.read_bytes())}
    bef=exp();r=call(extra or ['-c',launch,app/'app.py','--db',db],cwd,req)
    r.update({'db_before':pre,'db_after':snap(db),'export_before':bef,'export_after':exp(),'fresh_process':True,'application_files':tree(app)})
    return r
def req(op,inp={}):return {'operation':op,'input':inp}
def copydb(src,dst):dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dst);return dst
def save(id,result):write(OUT/(id+'.json'),result);return {'id':id,'status':'OBSERVED','evidence':id+'.json'}
def refs(ids):return {'evidence_ids':ids}
def main():
    with tempfile.TemporaryDirectory(prefix='b05-') as temp:
        t=Path(temp); data=t/'data';data.mkdir()
        with zipfile.ZipFile(__import__('io').BytesIO(base64.b64decode((ROOT/'inputs.zip.b64').read_bytes()))) as z:z.extractall(data)
        rt={'python':sys.version,'executable':ident(Path(sys.executable)),'platform':platform.platform(),'machine':platform.machine(),'sqlite':sqlite3.sqlite_version,'runner_os':os.environ.get('RUNNER_OS'),'image_os':os.environ.get('ImageOS'),'image_version':os.environ.get('ImageVersion'),'run_id':os.environ.get('GITHUB_RUN_ID'),'head':os.environ.get('GITHUB_SHA')}
        write(OUT/'runtime.json',rt)
        pins=load(data/'source_pins.json')
        assert all(ident(ENGINE/n)==v for n,v in pins.items()),'Frozen source identity mismatch'
        assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('x86_64','amd64')
        write(OUT/'source-verification.json',{'pinned':pins,'observed':{n:ident(ENGINE/n) for n in pins}})
        genpins=load(data/'generated_pins.json'); apps={}
        for n,alias in [('A_first','A'),('B_first','B'),('A_compatible','A_compatible'),('A_incompatible','A_incompatible')]:
            p=data/'generated'/n;assert tree(p)==genpins[n]; apps[alias]=p
        write(OUT/'reused-generated.json',genpins)
        for n in [1,2]:
            out=t/('C'+str(n))/'app';result=construct(data/'ENGINEERING/specs/C.json',out);save('construction-C'+str(n),result)
            if out.exists():shutil.copytree(out,OUT/('generated-C'+str(n)))
            if n==1:apps['C']=out
        items=load(data/'execution_mapping.json')
        for n in ['T01','T02','T03']:items.append({'id':n,'level':'construction refusal','input_file':'targeted/'+n+'.json','hosts':['ubuntu-24.04','windows-2022']})
        matrix=[]; dbs={n:t/'state'/n/'state.db' for n in 'ABC'}
        for n in 'AB':
            dbs[n].parent.mkdir(parents=True);save(n+'-init',appcase(apps[n],dbs[n],req('init')))
        dbs['C'].parent.mkdir(parents=True)
        def seeded(n,db,seed):
            db.parent.mkdir(parents=True,exist_ok=True)
            return [appcase(apps[n],db,req('init'))]+[appcase(apps[n],db,s) for s in seed]
        reg=load(data/'inputs/A_capacity_seed.json')
        for item in items:
            id=item['id'];level=item['level']
            row={'id':id,'level':level,'status':'BLOCKED','reason':'unhandled mapping'}
            try:
                if level=='construction refusal':
                    target=t/'neg'/id/'out'
                    row=save(id,construct(data/item['input_file'],target))
                elif level=='component':
                    p=call(['-c',"import sys,json;sys.path.insert(0,sys.argv[1]);import common; x=json.loads(sys.stdin.buffer.read());\ntry:\n v=common.calculate(x['operator'],x['operands']); print(json.dumps({'value':v,'type':type(v).__name__}))\nexcept Exception as e: print(json.dumps({'exception':type(e).__name__,'reason':str(e)}))",ENGINE],t,{'operator':item['operator'],'operands':item['operands']})
                    row=save(id,p)
                elif level=='application':
                    n=item['spec']
                    if id=='MI01':
                        d=t/'isolated'/'state.db';w=load(data/item['input_file'])
                        obs={'seed':seeded('A',d,w['seed']),'probes':[appcase(apps[k],d,w['probe']) for k in w['variants']]}
                        row=save(id,obs)
                    else:
                        request=req(item['operation'],item['input'])
                        if id=='A31':
                            d=t/'capacity'/'state.db';obs=seeded('A',d,reg);row=save(id,{'seed':obs,'probe':appcase(apps['A'],d,request)})
                        elif id=='C21':
                            obs={}
                            for name,inject in [('fault','yes'),('control','no')]:
                                d=copydb(dbs['C'],t/name/'state.db');log=d.parent/'trace.json'
                                obs[name]=appcase(apps['C'],d,request,extra=[ROOT/'fault.py',apps['C']/'app.py',d,log,inject])
                                obs[name]['trace']=load(log) if log.exists() else None
                            row=save(id,obs)
                        elif id.startswith('M'):
                            branch='M03' if id in ('M03','M04','M05') else ('M06' if id in ('M06','M07') else id)
                            d=t/'maintenance'/branch/'state.db'
                            if not d.exists():copydb(t/'A06.db',d)
                            row=save(id,appcase(apps[n],d,request))
                        else:
                            d=dbs[n]
                            if not apps[n].is_dir():raise ValueError('construction output absent')
                            row=save(id,appcase(apps[n],d,request))
                            if id=='A06' and d.exists():copydb(d,t/'A06.db')
                elif id=='G01':
                    row=save(id,{'new_C_repeat':[load(OUT/'construction-C1.json'),load(OUT/'construction-C2.json')],'A_B_reuse':'B03 generated identity verification','A_B_maintenance_reuse':genpins})
                elif id=='G02':row=save(id,refs([x['id'] for x in items if x['level']=='construction refusal']))
                elif id=='G03':row=save(id,{'coverage':'per-case read-only SQLite schema, integrity, foreign_key_check, typed rows and closed hashes','final':{n:snap(d) for n,d in dbs.items()}})
                elif id=='G04':
                    res={}
                    for x in items:
                        if x.get('operation')=='export' and x['id']!='C18':
                            r=req('export',{**x['input'],'target':'repeat-'+x['input']['target']});n=x['spec'];res[x['id']]=appcase(apps[n],dbs[n],r)
                    row=save(id,res)
                elif id=='G05':row=save(id,{'standalone_paths':{k:str(v.relative_to(t)) for k,v in apps.items()},'launcher':'isolated Python -I -B, only generated app directory explicitly inserted','restart':'each CLI operation distinct subprocess','imports':'no engine path inserted on application invocation','network':'no external app acquisition; OS isolation not measured'})
                elif id=='G06':
                    d=t/'compatible-regression'/'state.db';d.parent.mkdir(parents=True)
                    res={'init':appcase(apps['A_compatible'],d,req('init'))}
                    for a in items:
                        if a['level']=='application' and a['id'].startswith('A') and a['id']!='A31':
                            r=req(a['operation'],dict(a['input']))
                            if a['id']=='A11':r['input']['quantity']=13
                            res[a['id']]=appcase(apps['A_compatible'],d,r)
                    cap=t/'compatible-capacity'/'state.db';res['A31_seed']=seeded('A_compatible',cap,reg)
                    a=next(x for x in items if x['id']=='A31');res['A31']=appcase(apps['A_compatible'],cap,req(a['operation'],a['input']))
                    row=save(id,res)
                elif id=='G07':
                    res={}
                    for n in 'ABC':
                        if dbs[n].exists():
                            d=copydb(dbs[n],t/'delete-probe'/n/'state.db');res[n]=appcase(apps[n],d,req('delete',{}))
                    row=save(id,{'orphans':refs(['A09','B11','C03']),'delete_generic_request':res,'limitation':'mapping does not specify literal delete operation name; generic delete request observed'})
                elif id=='G08':row=save(id,refs(['A05','A06','A07','A08','C07','C08','C13','C21']))
                elif id=='B02-WITHHELD':row={'id':id,'status':'NOT_APPLICABLE','reason':'reviewer custody only; no execution'}
            except Exception as e:
                write(OUT/(id+'-harness-error.json'),{'exception':repr(e),'traceback':traceback.format_exc()});row={'id':id,'status':'BLOCKED','reason':repr(e),'evidence':id+'-harness-error.json'}
            matrix.append(row);write(OUT/'matrix.json',matrix)
        for n,d in dbs.items():
            if d.exists():shutil.copyfile(d,OUT/(n+'-final.db'))
        if (t/'A06.db').exists():shutil.copyfile(t/'A06.db',OUT/'A06.db')
        write(OUT/'resource.json',{'entries':len(matrix),'construction_attempts':2,'product_changes':0,'generated_source_edits':0,'model_calls_during_construction':0,'qualification_harness_model_assisted':True,'native_host':rt})
if __name__=='__main__':main()
