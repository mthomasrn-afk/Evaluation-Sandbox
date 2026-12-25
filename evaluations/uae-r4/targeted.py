import json,hashlib,pathlib,sys,subprocess,urllib.request,tarfile,os,tempfile
from project import project,PINS
out=pathlib.Path('r4-qualification');out.mkdir(exist_ok=True)
rows=[]
for key,name in [('astral_async_zip-0.0.22','astral_async_zip'),('rops-0.1.7','rops')]:
 with tempfile.TemporaryDirectory(prefix='r4-test-') as d:
  p=pathlib.Path(d);src=p/(key+'.crate');dst=p/(key+'-r4-source.tar.gz')
  url=f'https://static.crates.io/crates/{name}/{key}.crate'
  with urllib.request.urlopen(url,timeout=90) as r:src.write_bytes(r.read())
  receipt=project(key,src,dst)
  with tarfile.open(dst) as z:
   for m in z:
    if not (m.isfile() or m.isdir()) or pathlib.PurePosixPath(m.name).is_absolute() or '..' in pathlib.PurePosixPath(m.name).parts:raise RuntimeError('unsafe crate')
   z.extractall(p,filter='data')
  source=p/key; env=os.environ.copy();env.update(CARGO_INCREMENTAL='0',CARGO_PROFILE_DEV_DEBUG='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_TERM_COLOR='never',AWS_EC2_METADATA_DISABLED='true',AWS_ACCESS_KEY_ID='',AWS_SECRET_ACCESS_KEY='',AWS_SESSION_TOKEN='')
  # Stage only locked public test dependencies; compile/test offline. This is a targeted derivative-test witness, not the accepted 1211-crate cold maintenance proof.
  cmds=[['cargo','+1.100.1','fetch','--locked']]
  if name=='astral_async_zip':
   cmds += [['cargo','+1.100.1','test','--locked','--offline','--lib','encryption','--','--nocapture']]
  else:
   cmds += [['cargo','+1.100.1','test','--locked','--offline','--lib','--features','test-utils','integration::aws_kms::private_key::tests','--','--nocapture']]
  steps=[]
  for cmd in cmds:
   r=subprocess.run(cmd,cwd=source,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=420)
   # Output is withheld by default; only test counts, error type/code and digest retained.
   raw=r.stdout or b'';lines=raw.decode(errors='replace').splitlines()
   import re
   compact=[l.strip() for l in lines if re.fullmatch(r'(?:test [a-zA-Z0-9_:]+ \.\.\. (?:ok|FAILED)|test result: [a-zA-Z0-9 .;]+|error\[[A-Z0-9]+\]:.*)',l.strip())]
   rec={'operation':cmd[2],'exit':r.returncode,'output_sha256':hashlib.sha256(raw).hexdigest(),'test_summaries':[l for l in compact if not l.startswith('error[')],'compiler_error_codes':[l.split(']')[0]+']' for l in compact if l.startswith('error[')]}
   steps.append(rec);print(json.dumps({'crate':key,**rec}),flush=True)
   if r.returncode:break
  rows.append({'crate':key,'projection':{'successor':receipt['successor'],'unchanged_regular_members':receipt['unchanged_regular_members'],'postimage':receipt['changed']['postimage']},'steps':steps,'scope':'actual targeted local parser/encryption rejection tests only; no live AWS integration call, no public source output'})
  (out/'targeted.json').write_text(json.dumps(rows,indent=2)+'\n')
if any(len(x['steps'])!=2 or x['steps'][-1]['exit']!=0 or not any('test result: ok.' in l and not '0 passed' in l for l in x['steps'][-1]['test_summaries']) for x in rows):raise SystemExit(1)
