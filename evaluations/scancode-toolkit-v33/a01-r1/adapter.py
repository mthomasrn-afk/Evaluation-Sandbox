# SPDX-License-Identifier: MIT
"""Private local ScanCode execution over caller-supplied read-only snapshots."""
from runtime import *
from cdx_validate import validate

def safe_path(p):
    p=pathlib.Path(p).absolute()
    for x in [p,*p.parents]:
        if x.exists() or x.is_symlink():
            st=x.lstat()
            require(not x.is_symlink() and not (getattr(st,'st_file_attributes',0)&1024),'LINK_OR_REPARSE_REFUSED')
    return p.resolve()

def inventory(p):
    rows={}
    for x in ([p] if p.is_file() else sorted(p.rglob('*'))):
        safe_path(x)
        require(x.is_file() or x.is_dir(),'UNSUPPORTED_INPUT')
        if x.is_file():
            n=x.name if p.is_file() else x.relative_to(p).as_posix()
            require(n.casefold() not in {k.casefold() for k in rows},'PATH_COLLISION')
            rows[n]={'bytes':x.stat().st_size,'sha256':sha(x)}
            require(len(rows)<=10000 and rows[n]['bytes']<=64*1024*1024,'TARGET_LIMIT')
    require(sum(x['bytes'] for x in rows.values())<=256*1024*1024,'TARGET_LIMIT')
    return rows

def main():
    a=argparse.ArgumentParser()
    a.add_argument('--target',required=True,action='append')
    a.add_argument('--profile',choices=['license','package','combined','sbom'],default='combined')
    a.add_argument('--output-directory',required=True)
    a.add_argument('--repeat',type=int,choices=[1,2],default=1)
    x=a.parse_args()
    require(x.profile!='sbom','SBOM_EXPORT_UNSUPPORTED')
    # Public CI only approved synthetic harness, no arbitrary inputs or findings exported.
    require(not os.getenv('GITHUB_ACTIONS') or os.getenv('SC_SYNTHETIC_CONSUMER')=='1','PUBLIC_CI_NOT_SUPPORTED')
    out=safe_path(x.output_directory)
    targets=[safe_path(p) for p in x.target]
    require(not out.exists() and out.parent.is_dir(),'OUTPUT_EXISTS_OR_PARENT_MISSING')
    require(all(p.exists() and p!=out and not out.is_relative_to(p) and not p.is_relative_to(out) for p in targets),'TARGET_OUTPUT_OVERLAP')
    out.mkdir(mode=0o700)
    which={'Windows':'windows','Linux':'linux'}.get(platform.system())
    ev={'version':PINS['version'],'platform':which,'python':platform.python_version(),'arch':platform.machine(),'receipts':[],'targets':[],'profile':x.profile,'phase':'preflight','disposition':'BLOCKED'}
    try:
        require(which and struct.calcsize('P')==8 and platform.machine().lower() in ('amd64','x86_64'),'UNSUPPORTED_PLATFORM')
        require(platform.python_version()==PINS['python'],'PYTHON_PIN_MISMATCH')
        before=[inventory(p) for p in targets]
        with tempfile.TemporaryDirectory(prefix='sc_eval_local_') as t:
            root=pathlib.Path(t)
            # No evaluations are ever uploaded. Only pinned validator inputs, when needed, acquired.
            schema=validator_assets(root) if x.profile=='sbom' else None
            release,env,prefix,vp,scan,_=setup(root,ev)
            ev['phase']='scan'
            for i,p in enumerate(targets):
                work=root/f'target_{i}';work.mkdir()
                if p.is_file():
                    dup=work/p.name;shutil.copyfile(p,dup)
                else:
                    dup=work/'target';shutil.copytree(p,dup)
                require(inventory(dup)==before[i],'SOURCE_CHANGED_DURING_COPY')
                receipt={'index':i,'before':before[i],'runs':[]}
                ev['targets'].append(receipt)
                # No extraction of arbitrary caller archives; malformed ZIP refused before scan.
                if p.is_file() and p.suffix.lower()=='.zip' and not zipfile.is_zipfile(dup):
                    receipt['runs'].append({'status':'MALFORMED_INPUT','exit':None});continue
                for repeat in range(x.repeat):
                    dest=out/f'target-{i}-scan-{repeat}.json'
                    cmd=[scan,'--info','--processes','1','--json',dest,'--strip-root']
                    if x.profile in ('license','combined','sbom'):cmd.extend(['--license','--copyright'])
                    if x.profile in ('package','combined','sbom'):cmd.append('--package')
                    cdx=out/f'target-{i}-scan-{repeat}.cdx.json'
                    if x.profile=='sbom':cmd.extend(['--cyclonedx',cdx])
                    code,_=run([*cmd,dup],release,env,ev['receipts'],f'scan_{i}_{repeat}',prefix,timeout=300)
                    try:d=json.loads(dest.read_text(encoding='utf-8')) if dest.exists() else None
                    except ValueError:d={}
                    st=classification(code,d)
                    row={'status':st,'exit':code,'json_sha256':sha(dest) if dest.is_file() else None}
                    if st in ('SCAN_SUCCESS','SCAN_WITH_FINDINGS'):
                        norm=normalize(d)
                        row['semantic_sha256']=hashlib.sha256(json.dumps(norm,sort_keys=True,separators=(',',':')).encode()).hexdigest()
                    if x.profile=='sbom' and cdx.is_file():
                        cr,log=run([vp,HERE/'cdx_validate.py',cdx,schema],release,env,ev['receipts'],'cyclonedx_validation',prefix)
                        row['cyclonedx']={'validated':cr==0,'sha256':sha(cdx),'diagnostics':next((json.loads(l.split('CDX_VALIDATOR=',1)[1]) for l in log.decode('utf-8','replace').splitlines() if l.startswith('CDX_VALIDATOR=')),{})}
                        if cr:row['status']='INVALID_OUTPUT'
                    receipt['runs'].append(row)
                require(inventory(dup)==before[i],'SCANNER_SNAPSHOT_MUTATION')
                receipt['snapshot_preserved']=True
            ev['source_preserved']=[inventory(p)==b for p,b in zip(targets,before)]
            ev['disposition']='PASS_BOUNDED' if all(ev['source_preserved']) and all(r['status'] in ('SCAN_SUCCESS','SCAN_WITH_FINDINGS') for t in ev['targets'] for r in t['runs']) else 'BLOCKED'
        ev['cleanup_verified']=not root.exists()
        ev['phase']='completed'
    except Exception as exc:
        ev['failure_class']=str(exc) if re.fullmatch(r'[A-Z_]{5,80}',str(exc)) else type(exc).__name__
        ev['classification']='ACQUISITION_FAILURE' if ev['phase']=='acquisition' else 'SCANNER_FAILURE' if ev['phase']=='scan' else 'ADAPTER_FAILURE'
        if 'root' in locals():ev['cleanup_verified']=not root.exists()
    (out/'receipt.json').write_text(json.dumps(ev,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    return 0 if ev['disposition']=='PASS_BOUNDED' else 1
if __name__=='__main__':sys.exit(main())
