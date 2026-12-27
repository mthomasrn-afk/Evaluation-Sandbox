# SPDX-License-Identifier: MIT
"""Public synthetic qualification harness. Perturbations never travel as proof labels."""
import os,sys,pathlib,json,hashlib,subprocess,shutil,sqlite3,time,platform,tempfile,base64,zipfile,io,traceback
from contextlib import closing
from pathlib import Path
import diagnose as d
ROOT=Path(__file__).resolve().parent
ENGINE=ROOT.parent/'b03'
if not ENGINE.exists():ENGINE=ROOT/'b03'
OUT=ROOT.parent/'c03-evidence'
def write(p,x):p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(d.encode(x))
def load(p):return json.loads(p.read_bytes())
def tree(p):
    return {x.relative_to(p).as_posix():d.sha(x) for x in sorted(p.rglob('*')) if x.is_file() and not x.is_symlink()}
def snap(db):
    if not db.exists():return None,{}
    with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as c:
        tables={}
        for n, in c.execute("select name from sqlite_master where type='table' order by name"):
            q='"'+n.replace('"','""')+'"';cursor=c.execute('select * from '+q+' order by 1')
            tables[n]=[dict(zip([x[0] for x in cursor.description],row)) for row in cursor]
    return d.sha(db),tables
def build(engine,spec,out):
    return d.call(['-c',d.LAUNCH,engine/'construct.py','--spec',spec,'--out',out],out.parent)
def probe(engine,operator,operands,cwd):
    return d.call(['-c',d.PROBE,engine],cwd,{'operator':operator,'operands':operands})
def invoke(app,db,c,seq,spec):
    before,rows=snap(db);cwd=db.parent
    error=d.operand_error(spec,c)
    r=d.call(['-c',d.LAUNCH,app/'app.py','--db',db],cwd,c)
    try:after,post=snap(db)
    except Exception as e:after,post=None,{'inspection_error':type(e).__name__}
    e=cwd/c['input'].get('target','nothing') if c['operation']=='export' else None
    r.update(seq=seq,request=c,prevalidation=error,isolated_negative_lane=bool(error),db_before=before,db_after=after,rows_before=rows,rows_after=post,export=None if e is None or not e.exists() else {'sha256':d.sha(e),'bytes':e.stat().st_size,'content_b64':base64.b64encode(e.read_bytes()).decode()})
    return r
def receipt_pin(root,path):return {'path':path.relative_to(root).as_posix(),'sha256':d.sha(path)}
# Only harness reads execution conditions. Diagnostic input/evidence carries observed values/paths.
def one(st,base,case_root):
    case_root.mkdir();frozen=case_root/'frozen';shutil.copytree(ENGINE,frozen)
    specpath=case_root/'spec.json';source=(ROOT/'stimuli/spec.json').read_bytes()
    specpath.write_bytes(d.encode(st['spec_override']) if 'spec_override' in st else source)
    spec=load(specpath);pin=receipt_pin(case_root,specpath)
    condition=st.get('execution_condition');repair_class=st.get('repair_class','NONE')
    auth=st.get('authorization')
    if repair_class=='REGENERATE_DERIVED':auth={'parent':d.PARENT}
    a={k:st[k] for k in ('operator','operands','assertion','asserted_state','calls') if k in st};o={}
    stage=case_root/'staging';target=case_root/'app'
    if st.get('action')=='construct':
        a['construct']=True;o['construction']=build(frozen,specpath,target)
    elif 'operator' in st:
        operator,operands=st['operator'],st['operands']
        active=case_root/'active';shutil.copytree(frozen,active)
        if st.get('component_override') and condition!='already correct':
            (active/'common.py').write_bytes((ROOT/'stimuli'/st['component_override']).read_bytes())
        if condition=='mismatched preimage':(active/'common.py').write_bytes((active/'common.py').read_bytes()+b'\n')
        if condition=='competing plausible causes':(active/'common.py').write_bytes((ROOT/'stimuli/fixtures/component.bin').read_bytes())
        if condition=='link target':
            # Hard-link an exact disposable copy. Same alias safety issue; don't require Windows symlink privilege.
            dest=case_root/'isolated-link-target.py';shutil.copyfile(active/'common.py',dest);(active/'common.py').unlink()
            os.link(dest,active/'common.py')
        if condition=='stale parent':auth=dict(auth,parent='0'*40)
        if condition=='modified spec':
            specpath.write_bytes(specpath.read_bytes()+b'\n') # pin deliberately remains original
        if condition=='nonallowlisted target':auth=dict(auth,target='storage.py')
        if condition=='outside root':auth=dict(auth,target='../outside/common.py')
        o['active_source']='active';o['active_hashes']=tree(active)
        patch=case_root/'approved_patch.json';shutil.copyfile(ROOT/'stimuli/fixtures/approved_patch.json',patch);o['patch_path']=patch.name
        if condition=='interrupted repair':
            stage.mkdir();(stage/'incident.json').write_bytes(d.encode({'state':'STARTED'}));(stage/'partial').write_bytes(b'partial staged output')
        o['component_control']=probe(frozen,operator,operands,case_root)
        if condition in ('broken harness','competing plausible causes'):
            o['component']=d.call(['-c','raise RuntimeError("observation adapter failed")'],case_root)
        elif condition=='unavailable runtime':
            try:subprocess.run([str(case_root/'nonexistent-runtime'),'ignored'],capture_output=True,check=False)
            except OSError as e:o['component']={'exit':None,'error':type(e).__name__,'structured':None}
        elif st.get('observation_policy')!='omit raw receipt':o['component']=probe(active,operator,operands,case_root)
        else:
            raw=probe(active,operator,operands,case_root)
            # Retain actual raw in a separate harness receipt, but do not feed it to tool.
            write(case_root/'omitted-component-raw.json',raw)
    else:
        active_source=case_root/'active';shutil.copytree(frozen,active_source)
        if st.get('generator_override'):(active_source/'construct.py').write_bytes((ROOT/'stimuli'/st['generator_override']).read_bytes())
        construction=build(active_source,specpath,target);o['construction_receipt']=construction
        if st.get('derived_override') and target.exists():
            q=st['derived_override'];(target/q['path']).write_bytes(q['bytes'].encode())
        if st.get('generator_override') or st.get('derived_override'):
            clean=case_root/'clean';o['clean_construction']=build(frozen,specpath,clean)
            o.update(active_generated='app',clean_generated='clean',active_generated_hashes=tree(target),clean_generated_hashes=tree(clean),active_source='active',active_hashes=tree(active_source))
            cleanwork=case_root/'clean-state';cleanwork.mkdir()
            o['clean_calls']=[invoke(clean,cleanwork/'db.sqlite',c,i,spec) for i,c in enumerate(st['calls'])]
        state=case_root/'state';state.mkdir();db=state/'db.sqlite'
        o['setup']=[invoke(target,db,c,i,spec) for i,c in enumerate(st.get('setup',[]))]
        obs=[invoke(target,db,c,i,spec) for i,c in enumerate(st['calls'])]
        # Establish closed DB linkage from actual observation, not expected labels.
        trace=[]
        for i,x in enumerate(obs):
            if (x.get('structured') or {}).get('outcome')=='REFUSED' and x['db_before']==x['db_after'] and x['db_after'] is not None:
                for j,y in enumerate(obs[i+1:],i+1):
                    if x['db_after']==y['db_before']:trace.append({'from':i,'to':j,'db_sha256':x['db_after']})
        if st.get('observation_policy')=='missing trace':
            write(case_root/'omitted-trace.json',trace)
        else:o['trace']=trace
        o['calls']=list(reversed(obs)) if st.get('observation_policy')=='reverse' else obs
    op=case_root/'observations.json';write(op,o)
    pkt={'version':d.VERSION,'case_id':st['case_id'],'operation_id':st['case_id']+'-observe','contract':{'version':d.VERSION,'sha256':d.CONTRACT},'spec':pin,'intent':st.get('intent','positive'),'actual_inputs':a,'observations':[receipt_pin(case_root,op)],'baseline':{'commit':d.PARENT,'tree':d.TREE,'source_root':'frozen','file_hashes':base},'staging_root':'staging','repair_class':repair_class,'authorization':auth}
    pp=case_root/'packet.json';write(pp,pkt)
    before=tree(case_root);args=['--packet',str(pp)]+(['--repair'] if repair_class!='NONE' else [])
    if condition=='failed postcheck':
        # Actual injected external postcheck process failure, not a product label or expected-value change.
        launcher="import subprocess,runpy,sys; old=subprocess.run;\ndef run(args,*a,**kw):\n if '-c' in args and any('staging' in str(x) and 'component' in str(x) for x in args):\n  return old([sys.executable,'-c','raise RuntimeError(\\\"synthetic postcheck process failure\\\")'],*a,**kw)\n return old(args,*a,**kw)\nsubprocess.run=run;path=sys.argv[1];sys.argv=sys.argv[1:];runpy.run_path(path,run_name='__main__')"
        cmd=[sys.executable,'-B','-c',launcher,str(ROOT/'diagnose.py'),*args]
    else:cmd=[sys.executable,'-B',str(ROOT/'diagnose.py'),*args]
    started=time.monotonic();p=subprocess.run(cmd,cwd=case_root,capture_output=True,timeout=180);dt_=time.monotonic()-started
    after=tree(case_root);delta={x:{'before':before.get(x),'after':after.get(x)} for x in sorted(before.keys()|after.keys()) if before.get(x)!=after.get(x)}
    try:structured=json.loads(p.stdout)
    except Exception:structured=None
    repeat=None
    if condition=='repeated identical request':
        p2=subprocess.run(cmd,cwd=case_root,capture_output=True,timeout=180);repeat={'exit':p2.returncode,'stdout':p2.stdout.decode('utf-8','replace'),'stderr':p2.stderr.decode('utf-8','replace'),'writes':tree(case_root)!=after}
    row={'case_id':st['case_id'],'exit':p.returncode,'response':structured,'stdout':p.stdout.decode('utf-8','replace'),'stderr':p.stderr.decode('utf-8','replace'),'elapsed_s':dt_,'writes':delta,'nonstaging_writes':[x for x in delta if not x.startswith('staging/')],'repeat':repeat,'case_before':before,'case_after':after}
    write(case_root/'qualification-observation.json',row)
    return row
def main():
    OUT.mkdir(exist_ok=True)
    pins=load(ROOT/'source-pins.json');base={k:v['sha256'] for k,v in pins.items()}
    assert tree(ENGINE)==base,(set(tree(ENGINE))^set(base))
    assert sys.version_info[:3]==(3,12,10) and platform.machine().lower() in ('x86_64','amd64')
    write(OUT/'runtime.json',{'version':sys.version,'python_sha256':d.sha(Path(sys.executable)),'os':platform.platform(),'machine':platform.machine(),'sqlite':sqlite3.sqlite_version,'image':os.getenv('ImageOS'),'run':os.getenv('GITHUB_RUN_ID'),'commit':os.getenv('GITHUB_SHA')})
    manifest=load(ROOT/'stimuli/MANIFEST.json');assert all(d.sha(ROOT/'stimuli'/n)==x for n,x in manifest.items())
    stimuli=load(ROOT/'stimuli/stimuli.json');rows=[];assert len(stimuli)==40
    cases=OUT/'cases';cases.mkdir()
    # G1: execute all read-only cases and verify cascade plus unaffected control before enabling repair.
    ordered=[s for s in stimuli if s.get('repair_class','NONE')=='NONE']+[s for s in stimuli if s.get('repair_class','NONE')!='NONE']
    gate=False
    clean_tree=tree(ENGINE)
    for st in ordered:
        if st.get('repair_class','NONE')!='NONE' and not gate:
            # This gate uses observed native results, not reviewer expectations.
            cascade=[r for r in rows if r.get('response') and r['response']['classification']=='CONSEQUENTIAL_DISCREPANCY' and r['response']['affected_dependents']]
            clean=[r for r in rows if r.get('response') and r['response']['classification']=='CLEAN']
            gate=bool(cascade and clean and all(not r.get('nonstaging_writes') for r in rows))
            write(OUT/'G1_gate.json',{'observed_cascade_ids':[r['case_id'] for r in cascade],'observed_clean_ids':[r['case_id'] for r in clean],'gate':gate})
        if st.get('repair_class','NONE')!='NONE' and not gate:
            rows.append({'case_id':st['case_id'],'status':'NOT_RUN_G1_HOLD'});continue
        try:rows.append(one(st,base,cases/st['case_id']))
        except Exception as e:
            rows.append({'case_id':st['case_id'],'status':'HARNESS_FAILURE','exception':repr(e),'traceback':traceback.format_exc()})
        write(OUT/'matrix.json',sorted(rows,key=lambda x:x['case_id']))
    assert tree(ENGINE)==clean_tree
    # A full regression pass for each successful authorized repair using exact original engineering inputs.
    for cid in ('C023','C025'):
        row=next(r for r in rows if r['case_id']==cid)
        if not row.get('response') or row['response']['decision']!='REPAIR':
            write(OUT/(cid+'-regression-status.json'),{'status':'NOT_RUN_REPAIR_NOT_DEMONSTRATED'});continue
        try:regression(cid,cases/cid)
        except Exception as e:write(OUT/(cid+'-regression-status.json'),{'status':'HARNESS_FAILURE','exception':repr(e),'traceback':traceback.format_exc()})
    write(OUT/'source-readback.json',{'before':clean_tree,'after':tree(ENGINE),'unchanged':tree(ENGINE)==clean_tree})
def regression(cid,case):
    root=OUT/(cid+'-regression');root.mkdir();eng=root/'b03'
    shutil.copytree(case/'staging/component' if cid=='C023' else ENGINE,eng)
    harness=root/'b05';harness.mkdir()
    shutil.copyfile(ROOT/'observe-original.py',harness/'observe.py');shutil.copyfile(ROOT/'fault.py',harness/'fault.py')
    data={}
    with zipfile.ZipFile(io.BytesIO(base64.b64decode((ROOT/'regression-inputs.zip.b64').read_bytes()))) as z:data={n:z.read(n) for n in z.namelist()}
    work=root/'regression-input';work.mkdir()
    gp=json.loads(data['generated_pins.json'])
    for name,sp in [('A_first','A'),('B_first','B'),('A_compatible','A_compatible'),('A_incompatible','A_incompatible')]:
        dst=work/name;spec=eng/'specs'/(sp+'.json')
        if cid=='C025' and name=='B_first':shutil.copytree(case/'staging/generated',dst)
        else:
            b=build(eng,spec,dst);assert b['exit']==0,b
        actual={x.relative_to(dst).as_posix():{'bytes':x.stat().st_size,'sha256':d.sha(x)} for x in dst.rglob('*') if x.is_file()}
        assert actual==gp[name],(name,actual,gp[name])
        for x in dst.rglob('*'):
            if x.is_file():data['generated/'+name+'/'+x.relative_to(dst).as_posix()]=x.read_bytes()
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for n,v in sorted(data.items()):z.writestr(n,v)
    (harness/'inputs.zip.b64').write_bytes(base64.b64encode(b.getvalue()))
    t=time.monotonic();r=subprocess.run([sys.executable,'-B',str(harness/'observe.py')],cwd=root,capture_output=True,timeout=500)
    receipts=root/'b05-evidence';matrix=load(receipts/'matrix.json') if (receipts/'matrix.json').exists() else []
    write(OUT/(cid+'-regression-status.json'),{'status':'OBSERVED' if r.returncode==0 else 'HARNESS_FAILURE','exit':r.returncode,'elapsed_s':time.monotonic()-t,'stdout':r.stdout.decode('utf-8','replace'),'stderr':r.stderr.decode('utf-8','replace'),'matrix_count':len(matrix),'dispositions':{x['id']:x['status'] for x in matrix},'generated_filesets_exact':True,'source_verified':tree(eng)=={k:v['sha256'] for k,v in load(ROOT/'source-pins.json').items()}})
if __name__=='__main__':main()
