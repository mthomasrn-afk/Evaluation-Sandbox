"""Pre-render, source-only oracle; no Copier imports."""
import json, pathlib, zipfile, re, sys
from acquire import sha, PINS
def dump(x): return json.dumps(x,sort_keys=True,separators=(',',':')).encode()+b'\n'
names={k:next(n for n in PINS if n.startswith(k+'_')) for k in ('CP04','CP07','CP08','CP09','CP11')}
profiles={
 'cp04-github':('CP04','Templates/GITHUB_WINDOWS_2022',{'profile_name':'GITHUB_WINDOWS_2022'}),
 'cp04-local':('CP04','Templates/LOCAL_WINDOWS11',{'profile_name':'LOCAL_WINDOWS11'}),
 'cp07':('CP07','Templates/CP07_Recovery_Checkpoint',{'project_id':'SYNTHETIC-01','target_product':'Checkpoint Fixture','first_incomplete_gate':'G2'}),
 'cp08':('CP08','Candidate/template',{'release_name':'Synthetic release','release_id':'DEMO-1'}),
}
def main(root):
 z={k:zipfile.ZipFile(root/n) for k,n in names.items()}
 for variant in ('python-cli','python-library'):
  for mode in ('DEFAULT','PY311'):
   ident='cp09-'+variant[7:]+'-'+mode.lower()
   profiles[ident]=('CP09','Templates/'+variant,json.loads(z['CP09'].read(f'Profiles/{variant}_{mode}.json')))
 out={}
 for ident,(k,prefix,a) in profiles.items():
  t={n.removeprefix(prefix+'/'):z[k].read(n) for n in z[k].namelist() if n.startswith(prefix+'/') and not n.endswith('/')}
  expected={}
  for n,b in t.items():
   if n=='copier.yml':continue
   if n.endswith('.jinja'):
    b=re.sub(rb'{{\s*([a-z_]+)\s*}}',lambda m:a[m[1].decode()].encode(),b)
    assert not any(x in b for x in (b'{{',b'{%',b'{#'))
    n=n[:-6]
   expected[n]=sha(b)
  if k=='CP09':
   golden='goldens/Examples/'+prefix.split('/')[-1]+'_'+ident.split('-')[-1].upper()+'/'
   assert {n.removeprefix(golden):sha(z['CP11'].read(n)) for n in z['CP11'].namelist() if n.startswith(golden) and not n.endswith('/')}==expected
  out[ident]={'bundle':names[k],'prefix':prefix,'answers':a,'members':{n:sha(b) for n,b in sorted(t.items())},'outputs':expected}
 print(dump(out).decode(),end='')
if __name__=='__main__':main(pathlib.Path(sys.argv[1]))
