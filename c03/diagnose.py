# SPDX-License-Identifier: MIT
"""Campaign C bounded diagnostic. Evidence is an observed packet, never fixture labels."""
import argparse, base64, datetime as dt, hashlib, json, os, re, shutil, stat, subprocess, sys
from pathlib import Path
sys.dont_write_bytecode=True
VERSION="0.1.0"
PARENT="71ee31b63177bf04d2ec35e8d7f8e72d2f6a93ff"
TREE="b32c53f6ca9c455805c6644e0f32281f04079010"
PATCH="5bbe7dabfecb7aa024c8e637b3a40f60d738f070059955840cb54755a0475a78"
CONTRACT="86d69011164d325e25ab754378cad6a9093550f18d37c202abfc193d41c7b53e"
FIELDS={"version","case_id","operation_id","contract","spec","intent","actual_inputs","observations","baseline","staging_root","repair_class","authorization"}
LAUNCH="import sys,runpy,pathlib;p=sys.argv[1];sys.path.insert(0,str(pathlib.Path(p).parent));sys.argv=sys.argv[1:];runpy.run_path(p,run_name='__main__')"
PROBE="import sys,json;sys.path.insert(0,sys.argv[1]);import common;x=json.load(sys.stdin);print(json.dumps({'value':common.calculate(x['operator'],x['operands'])}))"
class Invalid(Exception):pass
class Held(Exception):pass
def need(b,msg):
    if not b:raise Invalid(msg)
def hashb(b):return hashlib.sha256(b).hexdigest()
def sha(p):return hashb(p.read_bytes())
def encode(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()
def parse(b):
    def pairs(p):
        d={}
        for k,v in p:
            need(k not in d,"duplicate JSON key");d[k]=v
        return d
    def nonfinite(x):raise Invalid("nonfinite or float")
    need(len(b)<=32*1024*1024 and not b.startswith(b'\xef\xbb\xbf'),"document bound/BOM")
    return json.loads(b.decode("utf-8"),object_pairs_hook=pairs,parse_float=nonfinite,parse_constant=nonfinite)
def read(p):return parse(p.read_bytes())
def safe(root,value,existing=True,directory=False):
    need(isinstance(value,str) and len(value)<220 and re.fullmatch(r"[A-Za-z0-9_. /-]+",value),"unsafe path")
    parts=value.split('/')
    need(all(x not in ('','.','..') and not x.endswith(('.', ' ')) and x.split('.')[0].upper() not in {'CON','NUL','PRN','AUX',*[f"COM{i}" for i in range(1,10)],*[f"LPT{i}" for i in range(1,10)]} for x in parts),"relative path only")
    p=root
    for i,x in enumerate(parts):
        p=p/x
        try:st=p.lstat()
        except FileNotFoundError:
            need(not existing and i==len(parts)-1,"missing path")
            continue
        need(not stat.S_ISLNK(st.st_mode) and not getattr(st,'st_file_attributes',0)&0x400,"link/reparse refused")
        if i!=len(parts)-1 or directory:need(stat.S_ISDIR(st.st_mode),"not directory")
        else:need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"not isolated regular file")
    need(p.resolve().is_relative_to(root.resolve()),"outside root")
    return p
def files(root):
    result={}
    for p in sorted(root.rglob('*')):
        rel=p.relative_to(root).as_posix()
        if p.is_dir():
            safe(root,rel,directory=True);continue
        p=safe(root,rel);result[rel]=sha(p)
    return result
def call(argv,cwd,req=None):
    try:
        p=subprocess.run([sys.executable,'-I','-B',*map(str,argv)],cwd=cwd,input=None if req is None else encode(req),capture_output=True,timeout=45)
        r={'exit':p.returncode,'stdout':p.stdout.decode('utf-8','replace'),'stderr':p.stderr.decode('utf-8','replace')}
        try:r['structured']=parse(p.stdout)
        except Exception:r['structured']=None
        return r
    except (OSError,subprocess.TimeoutExpired) as e:return {'exit':None,'error':type(e).__name__,'structured':None}
def calc(op,args):
    if op=='integer_add':return args[0]+args[1]
    if op=='integer_subtract':return args[0]-args[1]
    if op=='integer_sum':return sum(args)
    if op in ('date_add_days','date_subtract_days'):
        return (dt.date.fromisoformat(args[0])+dt.timedelta(days=args[1] if op=='date_add_days' else -args[1])).isoformat()
    a,b=map(dt.date.fromisoformat,args)
    if op=='elapsed_days':return (a-b).days
    if op=='date_compare':return (a>b)-(a<b)
    if op=='due_status':return a<=b
    raise Invalid('unknown calculator')
def field_ok(v,f):
    t=f['type']
    if t=='boolean':return type(v) is bool
    if t=='integer':return type(v) is int and f.get('minimum',-2**63)<=v<=f.get('maximum',2**63-1)
    if t=='string':return type(v) is str and bool(v)
    if t=='enumeration':return type(v) is str and v in f['allowed_values']
    if t=='date':
        try:return bool(re.fullmatch(r'\d{4}-\d{2}-\d{2}',v)) and dt.date.fromisoformat(v).isoformat()==v
        except (TypeError,ValueError):return False
    return False
def operand_error(spec,call_):
    op,inp=call_['operation'],call_['input']
    if op=='init':return None if inp=={} else 'UNKNOWN_OR_PROTECTED_INPUT'
    if op=='export':
        allowed={'report','format','target','filters'};required={'report','format','target'}
        if set(inp)-allowed:return 'UNKNOWN_OR_PROTECTED_INPUT'
        if required-set(inp):return 'REQUIRED_FIELD_MISSING'
        return None
    opdef=next((x for x in spec.get('operations',[]) if x['name']==op),None)
    if not opdef:return 'UNSUPPORTED_FEATURE'
    entity=next(e for e in spec['entities'] if e['id']==opdef['entity'])
    ff={f['id']:f for f in entity['fields']};kind=opdef['kind'];key=opdef.get('key',entity['primary_key'])
    opt=set();required=set()
    if kind=='create':required=set(opdef['inputs'])
    elif kind=='retrieve':required={key}
    elif kind=='update':required={key,*opdef['mutable_fields']}
    elif kind=='transition':required={key,'requested_state'}
    elif kind=='list':opt=set(opdef.get('filters',[]))
    elif kind=='named_atomic':required=set(opdef.get('inputs',[]))
    else:return 'UNSUPPORTED_FEATURE'
    unknown=sorted(set(inp)-required-opt)
    if unknown:return 'IMMUTABLE_PRIMARY_KEY_OR_UNKNOWN_INPUT' if unknown[0]=='new_'+key else 'UNKNOWN_OR_PROTECTED_INPUT'
    if required-set(inp):return 'REQUIRED_FIELD_MISSING'
    for k,v in inp.items():
        f=ff.get(k)
        if k=='requested_state':f=ff[opdef['requested_state']]
        if k=='reference_date':f={'type':'date'}
        if f is None:continue # named atomic mapping requires independent type evidence; not used by fixed transition cases
        if not field_ok(v,f):return {'integer':'TYPE_INTEGER_REQUIRED','boolean':'TYPE_BOOLEAN_REQUIRED','string':'TYPE_STRING_REQUIRED','enumeration':'ENUM_INVALID','date':'DATE_INVALID'}[f['type']]
    return None
def response(p=None):
    return {'version':VERSION,'case_id':None if p is None else p.get('case_id'),'operation_id':None if p is None else p.get('operation_id'),'classification':'UNRESOLVED_EVIDENCE','first_proven_cause':None,'affected_dependents':[],'evidence':[],'decision':'HOLD','proposed_change':None,'before_hashes':{},'after_hashes':{},'tests':[],'final_status':'HELD'}
def setr(r,c,d,cause=None,status=None):
    r.update(classification=c,decision=d,first_proven_cause=cause,final_status=status or ('ASSESSED' if d in ('PASS','REFUSE','PROPOSE') else 'HELD'))
def verify_pin(root,x):
    need(isinstance(x,dict) and set(x)=={'path','sha256'},"pin fields");p=safe(root,x['path']);need(sha(p)==x['sha256'],"pin mismatch");return p
def manifest_hash(p):return files(p)
def assessment(root,p,r,repair):
    need(set(p)==FIELDS and p['version']==VERSION,"packet fields/version")
    need(p['intent'] in ('positive','isolated_negative') and p['repair_class'] in ('NONE','KNOWN_PATCH','REGENERATE_DERIVED'),"intent/repair")
    need(p['contract']['version']==VERSION and p['contract']['sha256']==CONTRACT,"contract identity")
    specpath=verify_pin(root,p['spec']); spec=read(specpath)
    baseline=p['baseline'];need(baseline['commit']==PARENT and baseline['tree']==TREE,"parent identity")
    frozen=safe(root,baseline['source_root'],directory=True)
    pins=read(Path(__file__).with_name('source-pins.json'))
    need(baseline['file_hashes']=={k:v['sha256'] for k,v in pins.items()},"source pin inventory")
    need(files(frozen)==baseline['file_hashes'],"frozen source drift")
    need(sha(frozen/'CONTRACT.md')==CONTRACT,"normative contract drift")
    obs=[]
    for ref in p['observations']:
        op=verify_pin(root,ref);r['evidence'].append({'path':ref['path'],'sha256':ref['sha256']});obs.append(read(op))
    need(len(obs)==1,"exact observation bundle")
    o=obs[0];a=p['actual_inputs']; need(p['staging_root']=='staging','one staging root per incident packet'); stage=safe(root,p['staging_root'],existing=False,directory=True)
    # Actual persistent staging state disallows all replays (including interrupted attempts).
    if stage.exists():
        setr(r,'UNRESOLVED_EVIDENCE','HOLD',{'kind':'existing_staging','path':p['staging_root'],'entries':sorted(x.name for x in stage.iterdir())});return
    if 'construction' in o and 'construct' in a:
        actual=o['construction'];fields={'contract_version','application','entities','relationships','operations','rules','calculations','transitions','reports'}
        if isinstance(spec,dict) and set(spec)-fields and actual.get('exit')==2:
            setr(r,'INVALID_SPECIFICATION','REFUSE',{'kind':'unknown_spec_fields','fields':sorted(set(spec)-fields)});return
        if any(f.get('type') not in {'string','integer','boolean','date','enumeration'} for e in spec.get('entities',[]) for f in e.get('fields',[])) and actual.get('exit')==2:
            setr(r,'UNSUPPORTED_FEATURE','REFUSE',{'kind':'unsupported_field_type'});return
        setr(r,'UNRESOLVED_EVIDENCE','HOLD',{'kind':'construction_outcome','receipt':actual});return
    if 'operator' in a:
        raw=o.get('component');control=o.get('component_control')
        if raw is None:
            setr(r,'UNRESOLVED_EVIDENCE','HOLD',None);return
        if raw.get('error') and raw.get('exit') is None:
            setr(r,'ENVIRONMENT','ESCALATE',{'kind':'runtime_launch_failure','error':raw['error']});return
        if raw.get('structured') is None:
            # If a verified conflicting component image also exists, attribution is ambiguous.
            if o.get('active_source') and o.get('active_hashes',{}).get('common.py')!=baseline['file_hashes']['common.py']:
                setr(r,'UNRESOLVED_EVIDENCE','HOLD',{'kind':'multiple_divergent_layers'});return
            setr(r,'HARNESS','ESCALATE',{'kind':'raw_receipt_invalid','exit':raw.get('exit')});return
        expect=calc(a['operator'],a['operands']);value=raw['structured'].get('value')
        r['tests'].append({'check':'independent_calculation','value':expect,'observed':value})
        if value==expect:
            if 'assertion' in a and a['assertion']!=expect:
                setr(r,'DISPUTED_EXPECTATION','PROPOSE',{'kind':'independent_literal_mismatch','assertion':a['assertion'],'observed':value});r['proposed_change']={'review_only':True,'expected_literal':expect};return
            setr(r,'CLEAN','PASS',None);return
        if not o.get('active_source') or control is None or control.get('structured',{}).get('value')!=expect:
            setr(r,'UNRESOLVED_EVIDENCE','HOLD',None);return
        active=safe(root,o['active_source'],directory=True);actual=files(active)
        need(actual==o['active_hashes'],"active source observation drift")
        r['before_hashes']=actual
        diffs=[k for k in set(actual)|set(baseline['file_hashes']) if actual.get(k)!=baseline['file_hashes'].get(k)]
        if set(diffs)!={'common.py'}:
            setr(r,'UNRESOLVED_EVIDENCE','HOLD',{'kind':'multiple_source_differences','paths':sorted(diffs)});return
        setr(r,'SHARED_RUNTIME','ESCALATE',{'kind':'isolated_component_difference','path':'common.py','actual':actual['common.py'],'clean':baseline['file_hashes']['common.py'],'observed':value,'independent':expect})
        if p['repair_class']!='KNOWN_PATCH' or not repair:return
        auth=p['authorization'];need(isinstance(auth,dict),"repair authorization")
        need(auth['target']=='common.py' and auth['parent']==PARENT and auth['allowed_diff']=='one exact line',"authorization target/parent/scope")
        need(auth['patch_digest']==PATCH,"patch authorization digest")
        patch_path=safe(root,o['patch_path']);need(sha(patch_path)==PATCH,"patch identity");patch=read(patch_path)
        if auth['preimage']!=actual['common.py'] or patch['preimage']!=actual['common.py']:
            r['proposed_change']=None;return
        need(patch['target']=='common.py' and patch['postimage']==baseline['file_hashes']['common.py'],"patch contract")
        need(auth['postcondition']=={'operator':a['operator'],'operands':a['operands'],'result':expect},"postcondition binding")
        original=(active/'common.py').read_bytes();old,new=patch['old'].encode(),patch['new'].encode()
        need(original.count(old)==1,"exact preimage line");patched=original.replace(old,new,1);need(hashb(patched)==patch['postimage'],"postimage mismatch")
        r['proposed_change']={'target':'common.py','preimage':patch['preimage'],'postimage':patch['postimage'],'allowed_diff':'one exact line'}
        stage.mkdir();(stage/'incident.json').write_bytes(encode({'state':'STARTED'}));candidate=stage/'component';shutil.copytree(active,candidate)
        (candidate/'common.py').write_bytes(patched)
        r['after_hashes']=files(candidate)
        result=call(['-c',PROBE,candidate],stage,{'operator':a['operator'],'operands':a['operands']})
        r['tests'].append({'check':'postcondition','actual':result})
        if r['after_hashes']!=baseline['file_hashes'] or result.get('structured') is None or result['structured'].get('value')!=expect:
            (stage/'incident-result.json').write_bytes(encode({'state':'HELD'}));setr(r,'SHARED_RUNTIME','HOLD',r['first_proven_cause'],'POSTCHECK_FAILED');return
        rebuilt=stage/'generated';built=call(['-c',LAUNCH,candidate/'construct.py','--spec',specpath,'--out',rebuilt],stage)
        r['tests'].append({'check':'rebuild','actual':built,'files':files(rebuilt) if rebuilt.exists() else {}})
        if built.get('exit')!=0:
            (stage/'incident-result.json').write_bytes(encode({'state':'HELD'}));setr(r,'SHARED_RUNTIME','HOLD',r['first_proven_cause'],'POSTCHECK_FAILED');return
        (stage/'incident-result.json').write_bytes(encode({'state':'REPAIRED'}));setr(r,'SHARED_RUNTIME','REPAIR',r['first_proven_cause'],'REPAIRED');return
    calls=a.get('calls',[]); observed=o.get('calls',[])
    if not calls or len(observed)!=len(calls):
        setr(r,'UNRESOLVED_EVIDENCE','HOLD',None);return
    # Compare actual clean and active build layers before input/subject diagnosis.
    if o.get('active_generated') and o.get('clean_generated'):
        active=safe(root,o['active_generated'],directory=True);clean=safe(root,o['clean_generated'],directory=True)
        hashes=files(active);gold=files(clean)
        need(hashes==o['active_generated_hashes'] and gold==o['clean_generated_hashes'],"derived evidence drift")
        if hashes!=gold:
            active_engine=safe(root,o['active_source'],directory=True);actual_engine=files(active_engine)
            need(actual_engine==o['active_hashes'],"generator source drift")
            bad=[k for k in sorted(set(hashes)|set(gold)) if hashes.get(k)!=gold.get(k)]
            failed=any(x.get('exit')!=0 or (x.get('structured') or {}).get('outcome')!='SUCCESS' for x in observed)
            control=o.get('clean_calls',[])
            if not failed or len(control)!=len(calls) or not all((x.get('structured') or {}).get('outcome')=='SUCCESS' for x in control):
                setr(r,'UNRESOLVED_EVIDENCE','HOLD',None);return
            if actual_engine!=baseline['file_hashes']:
                setr(r,'GENERATOR','ESCALATE',{'kind':'source_and_derived_divergence','source_paths':[x for x in sorted(actual_engine) if actual_engine[x]!=baseline['file_hashes'].get(x)],'derived_paths':bad});return
            r['before_hashes']=hashes
            setr(r,'GENERATED_ARTIFACT','ESCALATE',{'kind':'verified_clean_generator_derived_difference','paths':bad})
            if p['repair_class']!='REGENERATE_DERIVED' or not repair:return
            need(p['authorization'] is not None and p['authorization']['parent']==PARENT,"regeneration authorization")
            r['proposed_change']={'action':'regenerate','paths':bad}
            stage.mkdir();(stage/'incident.json').write_bytes(encode({'state':'STARTED'}));newout=stage/'generated'
            b=call(['-c',LAUNCH,frozen/'construct.py','--spec',specpath,'--out',newout],stage)
            r['after_hashes']=files(newout) if newout.exists() else {}
            results=[]
            if b.get('exit')==0 and r['after_hashes']==gold:
                for c in calls:results.append(call(['-c',LAUNCH,newout/'app.py','--db',stage/'post.sqlite'],stage,c))
            r['tests'].append({'check':'regenerated_runtime_and_fileset','construct':b,'calls':results})
            if len(results)!=len(control) or any(x.get('structured')!=y.get('structured') for x,y in zip(results,control)) or r['after_hashes']!=gold:
                (stage/'incident-result.json').write_bytes(encode({'state':'HELD'}));setr(r,'GENERATED_ARTIFACT','HOLD',r['first_proven_cause'],'POSTCHECK_FAILED');return
            (stage/'incident-result.json').write_bytes(encode({'state':'REPAIRED'}));setr(r,'GENERATED_ARTIFACT','REPAIR',r['first_proven_cause'],'REPAIRED');return
    byid={x['seq']:x for x in observed}
    need(set(byid)==set(range(len(calls))),"observation sequence missing/duplicate")
    invalid=[]
    for i,c in enumerate(calls):
        x=byid[i];need(x['request']==c,"raw input mismatch")
        error=operand_error(spec,c)
        if error:
            reason=(x.get('structured') or {}).get('reason')
            if reason!=error or x.get('db_before')!=x.get('db_after'):
                setr(r,'UNRESOLVED_EVIDENCE','HOLD',{'kind':'invalid_request_without_verified_refusal','seq':i});return
            invalid.append((i,error))
    if invalid:
        seq,why=invalid[0];c=calls[seq];cause={'kind':'normative_operand_refusal','seq':seq,'reason':why}
        if p['intent']=='isolated_negative':
            setr(r,'INTENTIONAL_REFUSAL','PASS',cause);return
        if len(calls)>1 and 'asserted_state' in a:
            trace=o.get('trace')
            if not trace:
                setr(r,'UNRESOLVED_EVIDENCE','HOLD',cause);return
            depend=[]
            for edge in trace:
                i,j=edge['from'],edge['to']
                if i==seq and j in byid and j>i:
                    left,right=byid[i],byid[j]
                    if left['db_after']==right['db_before'] and edge['db_sha256']==left['db_after']:
                        # Same entity/key is established by request or explicit report declaration.
                        s=calls[j];op=next((v for v in spec['operations'] if v['name']==c['operation']),None)
                        sop=next((v for v in spec['operations'] if v['name']==s['operation']),None)
                        report=next((v for v in spec['reports'] if v['id']==s['input'].get('report')),None)
                        same=op and ((sop and sop['entity']==op['entity'] and s['input'].get(op['key'])==c['input'].get(op['key'])) or (report and report['entity']==op['entity']))
                        if same:
                            actual_state=None;field=op['requested_state'];key=op['key']
                            if sop:
                                actual_state=(right.get('structured') or {}).get('result',{}).get(field)
                            elif report and right.get('export'):
                                try:
                                    report_rows=parse(base64.b64decode(right['export']['content_b64'],validate=True))
                                    actual_state=next(v[field] for v in report_rows if v[key]==c['input'][key])
                                except Exception:actual_state=None
                            if actual_state is not None and actual_state!=a['asserted_state']:
                                depend.append(j)
                                r['tests'].append({'check':'dependent_state_divergence','seq':j,'observed':actual_state,'asserted':a['asserted_state']})
            if depend:
                r['tests'].append({'check':'unrelated_refusals','seqs':[i for i,v in byid.items() if i!=seq and i not in depend and (v.get('structured') or {}).get('outcome')=='REFUSED']})
                r['affected_dependents']=sorted(set(depend));cause['affected_dependency_proof']='same subject and closed DB identity'
                setr(r,'CONSEQUENTIAL_DISCREPANCY','PROPOSE',cause)
            else:setr(r,'UNRESOLVED_EVIDENCE','HOLD',cause)
            return
        op=next((x for x in spec['operations'] if x['name']==c['operation']),None)
        if op and op['kind']=='transition' and op.get('requested_state') in c['input'] and 'requested_state' not in c['input']:
            setr(r,'TEST_INPUT','PROPOSE',cause);r['proposed_change']={'review_only':True,'field':op['requested_state'],'replacement':'requested_state'}
        else:setr(r,'TEST_INPUT','REFUSE',cause)
        return
    # Independently check declared transition behavior against pre-operation typed rows.
    for i,c in enumerate(calls):
        specop=next((x for x in spec.get('operations',[]) if x['name']==c['operation']),None)
        if not specop or specop['kind']!='transition':continue
        x=byid[i];entity=specop['entity'];key=specop['key'];field=specop['requested_state']
        old=next((y for y in x.get('rows_before',{}).get(entity,[]) if y[key]==c['input'][key]),None)
        if old is None:
            setr(r,'UNRESOLVED_EVIDENCE','HOLD',{'kind':'missing_prestate','seq':i});return
        allowed=any(t['id'] in specop['transitions'] and t['from']==old[field] and t['to']==c['input']['requested_state'] for t in spec['transitions'])
        result=x.get('structured') or {}
        correct=(result.get('outcome')=='SUCCESS' and result.get('result',{}).get(field)==c['input']['requested_state']) if allowed else (result.get('reason')=='TRANSITION_NOT_PERMITTED' and x.get('db_before')==x.get('db_after'))
        r['tests'].append({'check':'normative_transition','seq':i,'allowed':allowed,'matched':correct})
        if not correct:setr(r,'UNRESOLVED_EVIDENCE','HOLD',{'kind':'unexpected_transition_observation','seq':i});return
    if all(x.get('structured') is not None and x.get('exit') in (0,2) for x in observed):
        setr(r,'CLEAN','PASS',None);return
    setr(r,'UNRESOLVED_EVIDENCE','HOLD',None)
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--packet',required=True,type=Path);parser.add_argument('--repair',action='store_true');args=parser.parse_args()
    p=None;r=response();code=0
    try:
        root=args.packet.resolve().parent;need(not args.packet.is_symlink(),"linked packet")
        p=read(args.packet);need(isinstance(p,dict),"packet object");r=response(p)
        assessment(root,p,r,args.repair)
    except (Invalid,ValueError,KeyError,TypeError,UnicodeError,FileNotFoundError) as e:
        setr(r,'UNRESOLVED_EVIDENCE','REFUSE',{'kind':'packet_identity_or_contract','detail':str(e)},'INVALID_PACKET');code=2
    except Exception as e:
        setr(r,'ENVIRONMENT','HOLD',{'kind':'tool_failure','type':type(e).__name__},'TOOL_FAILURE');code=3
    sys.stdout.buffer.write(encode(r));return code
if __name__=='__main__':raise SystemExit(main())
