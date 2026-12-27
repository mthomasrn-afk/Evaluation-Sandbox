from contextlib import closing
import base64,hashlib,json,os,platform,runpy,shutil,sqlite3,subprocess,sys,tempfile,traceback,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
ENGINE=ROOT.parent/'b03'
OUT=ROOT.parent/'b05r03-evidence'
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
    host='windows-2022' if platform.system()=='Windows' else 'ubuntu-24.04'
    rt={'python':sys.version,'executable':ident(Path(sys.executable)),'platform':platform.platform(),'machine':platform.machine(),'sqlite':sqlite3.sqlite_version,'runner_os':os.environ.get('RUNNER_OS'),'image_os':os.environ.get('ImageOS'),'image_version':os.environ.get('ImageVersion'),'run_id':os.environ.get('GITHUB_RUN_ID'),'head':os.environ.get('GITHUB_SHA')}
    write(OUT/'runtime.json',rt)
    assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('x86_64','amd64')
    assert rt['executable']['sha256']=={'ubuntu-24.04':'96b570567fe6afa8e7fe2278b1302be7f5320d8afa5f3ccd8d627796039499b2','windows-2022':'4d6f5f81a4bca11191c4c7c6b43632694d0a4ce74e068619d8fdc161d469859a'}[host]
    with tempfile.TemporaryDirectory(prefix='b05r03-') as temp:
        t=Path(temp);data=t/'data';data.mkdir()
        with zipfile.ZipFile(__import__('io').BytesIO(base64.b64decode((ROOT/'inputs.zip.b64').read_bytes()))) as z:z.extractall(data)
        pins=load(ROOT/'input-pins.json')
        assert tree(data)==pins
        source=load(data/'source-pins.json')
        observed={n:ident(ENGINE/n) for n in source}
        assert observed==source
        write(OUT/'source-verification.json',{'source_members':observed,'input_members':tree(data)})
        # Product directories deliberately separate from the frozen generator and the repository.
        apps={}
        for name,orig in [('A','A_first'),('B','B_first'),('C','C'),('A_compatible','A_compatible')]:
            path=t/('standalone-'+name);shutil.copytree(data/'generated'/orig,path);apps[name]=path
        def traced(n,db,r,label):
            log=t/'trace'/f'{label}.json';log.parent.mkdir(exist_ok=True)
            a=appcase(apps[n],db,r,extra=[ROOT/'trace_launch.py',apps[n]/'app.py',db,log])
            a['import_trace']=load(log) if log.exists() else None
            return a
        bd=t/'B-state'/'state.db';bd.parent.mkdir()
        save('B-init',traced('B',bd,req('init'),'B-init'))
        m=[x for x in load(data/'execution_mapping.json') if x.get('spec')=='B' and x['level']=='application']
        direct=load(data/'inputs/PRODUCT_B_INPUTS.json')
        assert len(m)==len(direct)==31
        for mapped,original in zip(m,direct):
            assert mapped['id']==original['id'] and mapped['operation']==original['operation']
            a=dict(original['input']);b=dict(mapped['input'])
            if a.pop('fresh_process',False):assert mapped['id'] in ('B26','B27')
            if a.pop('fresh_target',False):assert b.pop('target')==mapped['id']+('.csv' if a['format']=='CSV' else '.json')
            assert a==b
        matrix=[]
        for x in m:
            result=traced('B',bd,req(x['operation'],x['input']),x['id'])
            matrix.append(save(x['id'],result))
            write(OUT/'B-matrix.json',matrix)
        # Independent negative control: separate fresh DB, exact B01 initializer.
        pd=t/'protected'/'state.db';pd.parent.mkdir()
        control={'init':traced('B',pd,req('init'),'protected-init'),'seed':traced('B',pd,req(m[0]['operation'],m[0]['input']),'protected-seed')}
        control['probe']=traced('B',pd,load(data/'original-B16.json'),'protected-negative')
        save('protected-control',control)
        # G03: full B per-case snapshots; final database binary separately retained.
        shutil.copyfile(bd,OUT/'B-final.db')
        save('G03-B',{'final':snap(bd),'per_case_evidence':[x['id']+'.json' for x in m]})
        # G04: fresh exports, comparison of exact observed bytes; negative comparator
        # witnesses use altered copies of receipt data, never the product or DB.
        ex={}
        for x in m:
            if x['operation']!='export':continue
            id=x['id'];orig=load(OUT/(id+'.json'));r=req('export',{**x['input'],'target':'repeat-'+x['input']['target']})
            repeat=traced('B',bd,r,'repeat-'+id)
            a=base64.b64decode(orig['export_after'].get('content_b64',''))
            b=base64.b64decode(repeat['export_after'].get('content_b64',''))
            ex[id]={'original_member':id+'.json','repeat':repeat,'exact_byte_equal':a==b and bool(a)}
            if x['input']['format']=='CSV' and a:
                import csv,io
                rows=list(csv.reader(io.StringIO(a.decode('utf-8'),newline='')))
                if len(rows)>1 and rows[1]:
                    rows[1][0]+='-CHANGED';buf=io.StringIO(newline='');csv.writer(buf,lineterminator='\n').writerows(rows);changed=buf.getvalue().encode('utf-8')
                    ex[id]['changed_row_control']={'bytes_b64':b64(changed),'sha256':hashlib.sha256(changed).hexdigest(),'exact_byte_equal':a==changed}
                crlf=a.replace(b'\n',b'\r\n')
                ex[id]['lf_control']={'bytes_b64':b64(crlf),'sha256':hashlib.sha256(crlf).hexdigest(),'exact_byte_equal':a==crlf}
        save('G04-B',ex)
        # G05: targeted new import tracing only, reuse prior A/C final databases.
        stand={}
        for n,case in [('A','A25'),('C','C14')]:
            db=copydb(data/host/(n+'-final.db'),t/('probe-'+n)/'state.db')
            x=next(i for i in load(data/'execution_mapping.json') if i['id']==case)
            stand[n]={'preimage':ident(data/host/(n+'-final.db')),'prior_case':case,'observation':traced(n,db,req(x['operation'],x['input']),'standalone-'+n)}
        x=next(i for i in m if i['id']=='B26')
        stand['B']={'prior_case':'B26','observation':traced('B',bd,req(x['operation'],x['input']),'standalone-B')}
        save('G05-standalone',stand)
        # One genuinely missing repeat for compatible successor, per native platform.
        repeat=t/'compatible-repeat'/'app'
        build=construct(data/'A_compatible.json',repeat)
        build['prior_fileset']=tree(apps['A_compatible'])
        build['exact_repeat_equal']=build['files']==build['prior_fileset']
        save('F04-compatible-repeat',build)
        if repeat.exists():shutil.copytree(repeat,OUT/'generated-A_compatible-repeat')
        write(OUT/'resource.json',{'B_cases':len(matrix),'supplemental_control_calls':3,'B_repeat_exports':len(ex),'G05_targeted_probes':3,'compatible_fresh_constructions':1,'product_source_changes':0,'manual_generated_source_edits':0,'construction_time_model_calls':0})
if __name__=='__main__':main()
