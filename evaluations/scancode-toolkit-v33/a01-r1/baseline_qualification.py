# SPDX-License-Identifier: MIT
from runtime import *
from fixtures import create
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--output',required=True);args=ap.parse_args()
    out=pathlib.Path(args.output).resolve();require(not out.exists(),'OUTPUT_EXISTS')
    which={'Windows':'windows','Linux':'linux'}.get(platform.system())
    ev={'version':PINS['version'],'platform':which,'python':platform.python_version(),'arch':platform.machine(),'receipts':[],'checks':{},'disposition':'BLOCKED','phase':'preflight'}
    try:
        require(which and struct.calcsize('P')==8 and platform.machine().lower() in ('amd64','x86_64'),'UNSUPPORTED_PLATFORM')
        require(platform.python_version()==PINS['python'],'PYTHON_PIN_MISMATCH')
        with tempfile.TemporaryDirectory(prefix='sc_eval_') as temp:
            root=pathlib.Path(temp);env=env_for(root)
            schema_inputs=validator_assets(root)
            release,env,prefix,vp,scan,extract=setup(root,ev)
            receipts=ev["receipts"]
            ev['phase']='qualification';fixture=root/'fixture';oracle=create(fixture)
            ev['fixture_identity']=oracle['input_sha256']
            # Separate valid and invalid extraction to make negative outcome observable.
            code,_=run([extract,fixture/'archives'],release,env,receipts,'extract_valid',prefix)
            ev['checks']['extract_exit']={'pass':code==0}
            badcode,_=run([extract,fixture/'malformed'/'bad.zip'],release,env,receipts,'extract_malformed',prefix)
            bad=fixture/'malformed'/'bad.zip'
            invalid_zip=not zipfile.is_zipfile(bad)
            extracted=list(bad.parent.glob('bad.zip-extract*'))
            extracted_files=sum(1 for p in extracted for q in ([p] if p.is_file() else p.rglob('*')) if q.is_file())
            ev['checks']['malformed_archive']={'pass':invalid_zip and extracted_files==0,'upstream_exit':badcode,'extracted_files':extracted_files,'adapter_classification':'UNSUPPORTED_INPUT' if invalid_zip else 'UNEXPECTED_VALID_ARCHIVE','boundary':'Upstream can return zero without extraction. Adapter independently identifies invalid ZIP; zero is not interpreted as successful extraction.'}
            # No output of input-adjacent files outside the owned fixture directory.
            ev['checks']['extract_sentinel']={'pass':all((fixture/k).is_file() and sha(fixture/k)==v for k,v in oracle['input_sha256'].items())}
            reports=[];semantic=[]
            for i in (1,2):
                target=root/f'scan{i}.json'
                cmd=[scan,'--license','--copyright','--package','--info','--processes','1','--json',target]
                if ev['supported_outputs']['--strip-root']:cmd.append('--strip-root')
                if i==1:
                    if ev['supported_outputs']['--spdx-tv']:cmd.extend(['--spdx-tv',root/'report.spdx'])
                    if ev['supported_outputs']['--cyclonedx']:cmd.extend(['--cyclonedx',root/'report.cdx.json'])
                cmd.append(fixture)
                cr,_=run(cmd,release,env,receipts,f'scan_{i}',prefix)
                try:
                    data=json.loads(target.read_text(encoding='utf-8'))
                    require(isinstance(data.get('files'),list) and isinstance(data.get('headers'),list),'INVALID_OUTPUT_SHAPE')
                    norm=normalize(data);semantic.append(norm)
                    errors=sum(x['scan_errors_count'] for x in norm['files'])
                    reports.append({'status':status(cr,any(x['license'] or x['copyrights'] for x in norm['files']),bool(errors)),'exit':cr,'sha256':sha(target),'files':len(norm['files']),'packages':len(norm['packages']),'dependencies':len(norm['dependencies']),'file_errors':errors,'header_count':len(data['headers'])})
                except (OSError,ValueError,RuntimeError,KeyError):
                    reports.append({'status':status(cr,valid=False),'exit':cr});break
            ev['scan_reports']=reports
            if semantic:
                ev['checks'].update(grade(semantic[0],oracle))
                ev['observed_packages']=[{k:x.get(k) for k in ('type','name','version')} for x in semantic[0]['packages'] if x.get('name') and 'synthetic' in x['name']]
                ev['observed_dependencies']=[x for x in semantic[0]['dependencies'] if 'synthetic' in str(x.get('purl',''))]
                ev['semantic_sha256']=hashlib.sha256(json.dumps(semantic[0],sort_keys=True,separators=(',',':')).encode()).hexdigest()
            ev['checks']['repeatability']={'pass':len(semantic)==2 and semantic[0]==semantic[1],'scope':'sorted normalized file license/copyright/holder, package and declared dependency fields; not raw byte identity'}
            spdx=root/'report.spdx';cdx=root/'report.cdx.json'
            if spdx.is_file():
                code,validator_data=run([vp,HERE/'validate_spdx.py',spdx],release,env,receipts,'spdx_validation',prefix)
                spdx_text=spdx.read_text(encoding='utf-8',errors='replace')
                version_match=re.search(r'^SPDXVersion:\s*(SPDX-[0-9.]+)\s*$',spdx_text,re.M)
                ev['checks']['spdx']={'pass':code==0,'sha256':sha(spdx),'spdx_version':version_match.group(1) if version_match else None,'validation':'installed pinned spdx-tools parser and validator','validator_diagnostics':next((json.loads(line.split('SPDX_VALIDATOR=',1)[1]) for line in validator_data.decode('utf-8','replace').splitlines() if line.startswith('SPDX_VALIDATOR=')),{}),'structural_fields':{k:bool(re.search(r'^'+re.escape(k)+r':',spdx_text,re.M)) for k in ['SPDXVersion','DataLicense','SPDXID','DocumentName','DocumentNamespace','PackageName','FileName']}}
            else:ev['checks']['spdx']={'pass':False,'reason':'not generated or option unsupported'}
            if cdx.is_file():
                cdcode,cdlog=run([vp,HERE/'cdx_validate.py',cdx,schema_inputs],release,env,receipts,'cyclonedx_schema',prefix)
                ev['checks']['cyclonedx']={'pass':cdcode==0,'sha256':sha(cdx),'diagnostics':next((json.loads(l.split('CDX_VALIDATOR=',1)[1]) for l in cdlog.decode('utf-8','replace').splitlines() if l.startswith('CDX_VALIDATOR=')),{})}
            else:ev['checks']['cyclonedx']={'pass':False,'reason':'not generated'}
            # Recovery & error-classification controls without scanner payload disclosure.
            ev['checks']['classification_controls']={'pass':status(0)== 'SCAN_SUCCESS' and status(0,True)=='SCAN_WITH_FINDINGS' and status(1,partial=True)=='PARTIAL_SCAN' and status(1)=='SCANNER_FAILURE' and status(0,valid=False)=='INVALID_OUTPUT' and status(0,unsupported=True)=='UNSUPPORTED_INPUT'}
            ev['disposition']='PASS_BOUNDED' if all(x.get('pass') for k,x in ev['checks'].items() if k not in ('spdx','cyclonedx')) else 'BLOCKED'
            ev['phase']='completed'
        ev['cleanup_verified']=not root.exists()
    except (RuntimeError,OSError,ValueError,subprocess.SubprocessError) as exc:
        msg=str(exc)
        ev['failure_class']=msg if re.fullmatch(r'[A-Z_]{5,80}',msg) else type(exc).__name__
        if ev['phase']=='acquisition':ev['classification']='ACQUISITION_FAILURE'
        if 'root' in locals():ev['cleanup_verified']=not root.exists()
    out.write_text(json.dumps(ev,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    # Sanitized evidence only: no raw reports, upstream payload, dataset, or credentials.
    print('SC_EVAL_RECEIPT='+json.dumps(ev,sort_keys=True,separators=(',',':')))
    return 0 if ev['disposition']=='PASS_BOUNDED' else 1
if __name__=='__main__':sys.exit(main())
