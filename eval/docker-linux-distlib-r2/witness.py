from pathlib import Path
import io,tarfile,zipfile,json,hashlib,csv,gzip,lzma,copy,collections,os,urllib.request,subprocess,tempfile,base64
pins={'t32.exe': '6b4195e640a85ac32eb6f9628822a622057df1e459df7c17a12f97aeabc9415b', 't64-arm.exe': 'ebc4c06b7d95e74e315419ee7e88e1d0f71e9e9477538c00a93a9ff8c66a6cfc', 't64.exe': '81a618f21cb87db9076134e70388b6e9cb7c2106739011b6a51772d22cae06b7', 'w32.exe': '47872cc77f8e18cf642f868f23340a468e537e64521d9a3a416c8b84384d064b', 'w64-arm.exe': 'c5dc9884a8f458371550e09bd396e5418bf375820a31b9899f6499bf391c7b2e', 'w64.exe': '7a319ffaba23a017d7b1e18ba726ba6c54c53d6446db55f92af53c279894f8ad'}
def sha(b):return hashlib.sha256(b).hexdigest()
def j(x):return (json.dumps(x,sort_keys=True,indent=2)+'\n').encode()
def ident(q):return {'filename':q.name,'bytes':q.stat().st_size,'sha256':hashlib.file_digest(open(q,'rb'),'sha256').hexdigest()}
wpath='usr/local/lib/python3.12/ensurepip/_bundled/pip-25.0.1-py3-none-any.whl'
install='usr/local/lib/python3.12/site-packages/'
wheel_record='pip-25.0.1.dist-info/RECORD'
removals=[];changes=[]
def record_rewrite(b,remove):
 rows=list(csv.reader(io.StringIO(b.decode('utf8'))));matching=[x for x in rows if x[0] in remove];assert len(matching)==len(remove)
 f=io.StringIO(newline='');csv.writer(f,lineterminator='\n').writerows([x for x in rows if x[0] not in remove]);return f.getvalue().encode()
def rewrite_wheel(b,lane):
 z=zipfile.ZipFile(io.BytesIO(b));removed={'pip/_vendor/distlib/'+n for n in pins};assert all(sha(z.read(n))==pins[n.rsplit('/',1)[-1]] for n in removed)
 for n in sorted(removed):removals.append({'lane':lane,'member':n,'sha256':sha(z.read(n)),'bytes':len(z.read(n))})
 mem=io.BytesIO()
 old=z.read(wheel_record);new=record_rewrite(old,removed)
 with zipfile.ZipFile(mem,'w') as o:
  for i in z.infolist():
   if i.filename not in removed:o.writestr(copy.copy(i),new if i.filename==wheel_record else z.read(i))
 res=mem.getvalue();newz=zipfile.ZipFile(io.BytesIO(res));assert newz.testzip() is None;assert set(z.namelist())-set(newz.namelist())==removed
 assert all(z.read(n)==newz.read(n) for n in newz.namelist() if n!=wheel_record)
 # independently verify actual hash/size rows.
 import base64
 for n,h,size in csv.reader(io.StringIO(newz.read(wheel_record).decode())):
  if h:
   assert h=='sha256='+base64.urlsafe_b64encode(hashlib.sha256(newz.read(n)).digest()).decode().rstrip('=') and int(size)==len(newz.read(n))
 changes.append({'lane':lane,'member':wheel_record,'preimage':sha(old),'postimage':sha(new),'unaffected_members':len(newz.namelist())-1})
 return res
def meta(t):
 return (t.name,t.mode,t.uid,t.gid,t.uname,t.gname,t.mtime,t.type.decode('latin1'),t.linkname,t.devmajor,t.devminor,{k:v for k,v in t.pax_headers.items() if k!='size'})
def transform_tar(original,dest,lane,compression):
 removed=set();modified=set();before={};after={}
 with tarfile.open(fileobj=io.BytesIO(original),mode='r|*') as a:
  if compression=='gz':stream=gzip.GzipFile(filename='',mode='wb',fileobj=dest,mtime=0,compresslevel=9)
  elif compression=='xz':stream=lzma.LZMAFile(dest,mode='wb',preset=6)
  else:raise ValueError(compression)
  with stream,tarfile.open(fileobj=stream,mode='w|',format=tarfile.PAX_FORMAT) as b:
   for t in a:
    n=t.name.removeprefix('./');assert n not in before
    d=a.extractfile(t).read() if t.isfile() else b''
    before[n]=(meta(t),len(d),sha(d))
    if lane=='oci' and n.startswith(install+'pip/_vendor/distlib/') and n.rsplit('/',1)[-1] in pins:
     assert sha(d)==pins[n.rsplit('/',1)[-1]]
     removals.append({'lane':lane,'member':n,'sha256':sha(d),'bytes':len(d)});removed.add(n);continue
    nd=d
    if n==wpath and lane=='oci' or lane=='source' and n.endswith('/Lib/ensurepip/_bundled/pip-25.0.1-py3-none-any.whl'):
     nd=rewrite_wheel(d,lane+'-nested-wheel')
    elif lane=='oci' and n==install+wheel_record:
     nd=record_rewrite(d,{'pip/_vendor/distlib/'+x for x in pins})
    nt=copy.copy(t)
    if nd!=d:
     nt.pax_headers=copy.copy(t.pax_headers);nt.pax_headers.pop('size',None);nt.size=len(nd);modified.add(n)
     changes.append({'lane':lane,'member':n,'preimage':sha(d),'postimage':sha(nd),'pre_bytes':len(d),'post_bytes':len(nd)})
    b.addfile(nt,io.BytesIO(nd) if nt.isfile() else None)
 with tarfile.open(fileobj=io.BytesIO(dest.getvalue()),mode='r|*') as v:
  for t in v:
   n=t.name.removeprefix('./');assert n not in after
   d=v.extractfile(t).read() if t.isfile() else b'';after[n]=(meta(t),len(d),sha(d));assert sha(d) not in pins.values()
   if n.endswith('.whl'):
    w=zipfile.ZipFile(io.BytesIO(d));assert all(sha(w.read(x)) not in pins.values() for x in w.namelist() if not x.endswith('/'))
 assert set(before)-set(after)==removed and not set(after)-set(before)
 assert all(before[n]==after[n] for n in after if n not in modified)
 assert all(before[n][0]==after[n][0] for n in modified)
 assert (len(removed),len(modified))==((6,2) if lane=='oci' else (0,1))
 return {'lane':lane,'original_members':len(before),'successor_members':len(after),'removed':sorted(removed),'modified':sorted(modified),'unaffected_identical_content_and_effective_metadata':len(after)-len(modified)}
ORIGINAL_MANIFEST='sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7'
ORIGINAL_LAYER='sha256:8a8b5c01cd79bc0ba4a458a4b53fa786bdaeeb3efd2b757ba8edc707c61caa2d'
EXPECTED_LAYER='sha256:40648b20103fc97e06c30f96d55ac2c18bdac0a292c5f91d2284a89b480dc8e7'
EXPECTED_DIFF='sha256:b13364a24d12c5e892b4f0ad35e57482d6653aa5883a7a6583bed5a70d525577'
EXPECTED_CONFIG='sha256:3bab7aea4b4573f6c74f58295bf5427abb19480fcff0b9d06da582f842a69876'
EXPECTED_MANIFEST='sha256:edf69cdf012e9f5bddd09d4906be7b2521b7793bfba4967df62540f40a172234'
# Official public registry only; no private candidate transfer.
REG='https://registry-1.docker.io/v2/library/python'
def fetch(u,headers={}):
 return urllib.request.urlopen(urllib.request.Request(u,headers=headers),timeout=60).read()
token=json.loads(fetch('https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/python:pull'))['token']
headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json'}
def blob(d):
 b=fetch(REG+'/blobs/'+d,headers);assert sha(b)==d[7:];return b
b=fetch(REG+'/manifests/'+ORIGINAL_MANIFEST,headers);assert sha(b)==ORIGINAL_MANIFEST[7:]
m=json.loads(b);c=json.loads(blob(m['config']['digest']));n=[x['digest'] for x in m['layers']].index(ORIGINAL_LAYER)
mem=io.BytesIO();comparison=transform_tar(blob(ORIGINAL_LAYER),mem,'oci','gz');new_b=mem.getvalue();new_layer='sha256:'+sha(new_b);new_diff='sha256:'+sha(gzip.decompress(new_b))
assert new_layer==EXPECTED_LAYER and new_diff==EXPECTED_DIFF
m['layers'][n].update(digest=new_layer,size=len(new_b));c['rootfs']['diff_ids'][n]=new_diff;c.setdefault('config',{}).setdefault('Labels',{})['org.opencontainers.image.description']='Linux-only Distlib launcher exclusion; independently derived from pinned upstream image'
cb=j(c);cd='sha256:'+sha(cb);m['config'].update(digest=cd,size=len(cb));mb=j(m);md='sha256:'+sha(mb);assert cd==EXPECTED_CONFIG and md==EXPECTED_MANIFEST and len(removals)==12
print('EXACT_RECONSTRUCTION',json.dumps({'manifest':md,'config':cd,'layer':new_layer,'diff_id':new_diff,'comparison':comparison,'removed':len(removals)},sort_keys=True),flush=True)
with tempfile.TemporaryDirectory(prefix='docker-linux-witness-') as tmp:
 p=Path(tmp);image=p/'container.tar';tag='factory-distlib-witness:local'
 idx={'schemaVersion':2,'manifests':[{'mediaType':'application/vnd.oci.image.manifest.v1+json','digest':md,'size':len(mb),'platform':{'os':'linux','architecture':'amd64'},'annotations':{'org.opencontainers.image.ref.name':tag}}]}
 blobs={md:mb,cd:cb,new_layer:new_b}
 for x in m['layers']:
  if x['digest'] not in blobs:blobs[x['digest']]=blob(x['digest'])
 def tarput(t,name,b):
  i=tarfile.TarInfo(name);i.size=len(b);t.addfile(i,io.BytesIO(b))
 with tarfile.open(image,'w') as t:
  tarput(t,'oci-layout',j({'imageLayoutVersion':'1.0.0'}));tarput(t,'index.json',j(idx))
  for k,b in sorted(blobs.items()):tarput(t,'blobs/sha256/'+k[7:],b)
 def run(args,timeout=120,check=True):
  r=subprocess.run(args,capture_output=True,text=True,timeout=timeout);print('EXEC',json.dumps({'operation':args[1] if len(args)>1 else args[0],'exit':r.returncode,'stdout_sha256':sha(r.stdout.encode()),'stderr_sha256':sha(r.stderr.encode())}),flush=True)
  if check and r.returncode:raise RuntimeError('command failed '+str(r.returncode))
  return r
 load=run(['docker','load','-i',str(image)],check=False)
 if load.returncode:
  names=[]
  with tarfile.open(image,'w') as t:
   tarput(t,cd[7:]+'.json',cb)
   for i,x in enumerate(m['layers']):
    raw=gzip.decompress(blobs[x['digest']]);assert sha(raw)==c['rootfs']['diff_ids'][i][7:];name='layer'+str(i)+'/layer.tar';tarput(t,name,raw);names.append(name)
   tarput(t,'manifest.json',j([{'Config':cd[7:]+'.json','RepoTags':[tag],'Layers':names}]))
  run(['docker','load','-i',str(image)]);print('LOAD_METHOD docker-archive-from-exact-oci',flush=True)
 else:print('LOAD_METHOD oci-archive',flush=True)
 actual=json.loads(run(['docker','image','inspect',tag]).stdout)[0];assert actual['Id']==cd and actual['RootFS']['Layers']==c['rootfs']['diff_ids']
 fixture=p/'fixture';fixture.mkdir();whl=fixture/'witness_pkg-0.0.1-py3-none-any.whl';dist='witness_pkg-0.0.1.dist-info/'
 files={'witness_pkg.py':b'def main():\n    print("LINUX_CONSOLE_OK")\n',dist+'METADATA':b'Metadata-Version: 2.1\nName: witness-pkg\nVersion: 0.0.1\n',dist+'WHEEL':b'Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n',dist+'entry_points.txt':b'[console_scripts]\nwitness-console=witness_pkg:main\n'}
 record=io.StringIO(newline='');w=csv.writer(record,lineterminator='\n')
 for n,b in files.items():w.writerow([n,'sha256='+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip('='),len(b)])
 w.writerow([dist+'RECORD','','']);files[dist+'RECORD']=record.getvalue().encode()
 with zipfile.ZipFile(whl,'w') as z:
  for n,b in files.items():z.writestr(n,b)
 code='''set -eu
python -c 'import sys; assert sys.version_info[:3]==(3,12,16); print("PYTHON_OK")'
python -m ensurepip --version
python -m venv --without-pip /tmp/r2venv
/tmp/r2venv/bin/python -m ensurepip --default-pip
/tmp/r2venv/bin/python -m pip install --no-index --no-deps --find-links=/fixture witness-pkg==0.0.1
test "$(/tmp/r2venv/bin/witness-console)" = LINUX_CONSOLE_OK
echo VENV_ENSUREPIP_OFFLINE_CONSOLE_OK'''
 r=run(['docker','run','--rm','--network','none','--mount','type=bind,source='+str(fixture)+',target=/fixture,readonly',tag,'sh','-c',code]);assert 'PYTHON_OK' in r.stdout and 'VENV_ENSUREPIP_OFFLINE_CONSOLE_OK' in r.stdout
 print('FUNCTIONAL_PASS Python ensurepip venv offline pip Linux console script',flush=True)
 run(['docker','image','rm',tag])
