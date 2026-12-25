# SPDX-License-Identifier: MIT
"""Independent synthetic CLI consumer; logs only bounded, public-safe result records."""
from pathlib import Path
import tempfile,subprocess,os,sys,json,hashlib,platform
from runtime import classification,sha
HERE=Path(__file__).resolve().parent
def main():
    r={'platform':platform.system(),'python':platform.python_version(),'checks':{},'semantic':[]}
    checks=r['checks']
    with tempfile.TemporaryDirectory(prefix='evaluation_consumer_') as td:
        root=Path(td);target=root/'independent fixture with spaces';target.mkdir()
        (target/'NOTICE.txt').write_bytes(b'Copyright (c) 2022 Synthetic Apricot Research\nSPDX-License-Identifier: MIT\n')
        (target/'pyproject.toml').write_bytes(b'[project]\nname="synthetic-apricot-tool"\nversion="5.4.3"\nlicense="MIT"\ndependencies=["synthetic-apricot-leaf>=1.2"]\n')
        clean=root/'clean.txt';clean.write_bytes(b'42\n')
        out=root/'output';env=dict(os.environ);env['SC_SYNTHETIC_CONSUMER']='1'
        before={p.name:sha(p) for p in [target/'NOTICE.txt',target/'pyproject.toml',clean]}
        p=subprocess.run([sys.executable,HERE/'adapter.py','--profile','combined','--target',str(target),'--target',str(clean),'--repeat','2','--output-directory',str(out)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=600)
        r['cli_exit']=p.returncode;r['cli_log_hash']=hashlib.sha256(p.stdout).hexdigest()
        if (out/'receipt.json').exists():
            receipt=json.loads((out/'receipt.json').read_text(encoding='utf-8'));r['receipt']=receipt
            checks['acquisition']=bool(receipt.get('acquisition'))
            checks['installation']=len(receipt.get('installed_wheels',[]))==81
            checks['exit']=p.returncode==0
            checks['cleanup']=receipt.get('cleanup_verified') is True
            checks['source_preservation']=before=={p.name:sha(p) for p in [target/'NOTICE.txt',target/'pyproject.toml',clean]} and receipt.get('source_preserved')==[True,True]
            for i in range(2):
                f=out/f'target-0-scan-{i}.json'
                if f.is_file():
                    data=json.loads(f.read_text(encoding='utf-8'))
                    checks[f'license_{i}']=any(x.get('detected_license_expression_spdx')=='MIT' and x.get('path','').endswith('NOTICE.txt') for x in data['files'])
                    checks[f'copyright_{i}']=any('Synthetic Apricot Research' in str(x.get('copyrights')) for x in data['files'])
                    checks[f'package_{i}']=any(x.get('name')=='synthetic-apricot-tool' and x.get('version')=='5.4.3' for x in data.get('packages',[]))
                    checks[f'dependency_{i}']=any('synthetic-apricot-leaf' in str(x.get('purl')) for x in data.get('dependencies',[]))
            ts=receipt.get('targets',[])
            if len(ts)==2:
                r['semantic']=[[x.get('semantic_sha256') for x in t['runs']] for t in ts]
                checks['repeatability']=all(len(z)==2 and z[0] is not None and z[0]==z[1] for z in r['semantic'])
                checks['actual_findings']=all(x['status']=='SCAN_WITH_FINDINGS' for x in ts[0]['runs'])
                checks['actual_clean']=all(x['status']=='SCAN_SUCCESS' for x in ts[1]['runs'])
        # Explicit deterministic negative controls; no false claims of actual upstream failures.
        valid={'headers':[{}],'files':[{'path':'toy.txt','scan_errors':[]}],'packages':[]}
        partial={'headers':[{}],'files':[{'path':'toy.txt','scan_errors':['synthetic interruption']}]}
        control={'partial':classification(1,partial),'unsupported':classification(0,valid,unsupported=True),'malformed':classification(0,valid,malformed=True),'invalid':classification(0,{}),'scan_failure':classification(3,None)}
        checks['fault_injection']=list(control.values())==['PARTIAL_SCAN','UNSUPPORTED_INPUT','MALFORMED_INPUT','INVALID_OUTPUT','SCANNER_FAILURE']
        r['fault_injection']=control;r['fault_injection_boundary']='Adapter classification only; not actual upstream faults.'
        # Pinned acquisition guard, deterministic failure injection; no remote request.
        import runtime,io
        from unittest.mock import patch
        class FakeResponse(io.BytesIO):
            def geturl(self):return 'https://example.invalid/synthetic'
        with patch('runtime.urllib.request.urlopen',return_value=FakeResponse(b'wrong bytes')):
            try:runtime.acquire(root,'windows');checks['acquisition_failure_injection']=False
            except RuntimeError as exc:checks['acquisition_failure_injection']=str(exc)=='ACQUISITION_DIGEST_MISMATCH'
        # Path overlap refusal using actual public CLI, before acquisition.
        q=subprocess.run([sys.executable,HERE/'adapter.py','--target',str(target),'--output-directory',str(target/'bad')],env=env,capture_output=True,timeout=30)
        checks['overlap_refusal']=q.returncode!=0 and not (target/'bad').exists()
    r['consumer_temp_cleanup']=not root.exists()
    checks['consumer_temp_cleanup']=r['consumer_temp_cleanup']
    print('SC_CONSUMER_RECEIPT='+json.dumps(r,sort_keys=True,separators=(',',':')))
    return 0 if checks and all(checks.values()) else 1
if __name__=='__main__':sys.exit(main())
