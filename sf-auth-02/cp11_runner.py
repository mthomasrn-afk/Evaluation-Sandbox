"""Independent CP-11 case runner. No incumbent controller or admission input."""
import json, pathlib, subprocess, sys
from controller import APP, PROFILES, enc, render, sha
CASES={
 'POS-CLI-DEFAULT-69141C9F9651':'cp09-cli-default',
 'POS-LIB-DEFAULT-A382BE4F7866':'cp09-library-default',
 'POS-CLI-PY311-26E8888685C9':'cp09-cli-py311',
 'POS-LIB-PY311-4DD4DDEF6F55':'cp09-library-py311'}
def run(root,catalog):
    lock=json.loads((APP/'cp11_lock.json').read_bytes())
    if sha(catalog.read_bytes())!=lock['catalog_sha256'] or sha((APP/'profiles.json').read_bytes())!=lock['profiles_sha256']:
        raise ValueError('case or profile identity')
    ids={x['case_id'] for x in json.loads(catalog.read_bytes())['cases']}
    if not CASES.keys()<=ids:raise ValueError('case membership')
    root.mkdir()
    summary={}
    for case,profile in CASES.items():
        try:
            digest,res=render(profile,root/(case+'.zip'))
            summary[case]={'status':'DEVELOPER_MATCH','zip_sha256':digest,'outputs':PROFILES[profile]['outputs'],'count':len(res['files']),'answer_sha256':res['answers_sha256'],'child_status':0}
        except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as e:
            summary[case]={'status':'FAILED','detail':str(e)[:4096]}
        with (root/(case+'.json')).open('xb') as f:f.write(enc(summary[case]))
    with (root/'summary.json').open('xb') as f:f.write(enc(summary))
    print(json.dumps(summary,sort_keys=True))
    return 0 if all(v['status']=='DEVELOPER_MATCH' for v in summary.values()) else 1
if __name__=='__main__':sys.exit(run(pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2])))
