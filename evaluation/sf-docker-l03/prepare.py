"""Stage exact release assets using anonymous HTTPS; verify every selected identity."""
import pathlib,subprocess,json,hashlib,zipfile,sys,tarfile,io,gzip
base=pathlib.Path(__file__).resolve().parent; w=pathlib.Path(sys.argv[1]); w.mkdir(exist_ok=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def get(url,p,n,h):
 subprocess.run(['curl','-fLsS','--retry','2','--connect-timeout','30','--max-time','300',url,'-o',str(p)],check=True)
 assert p.stat().st_size==n and hashlib.file_digest(p.open('rb'),'sha256').hexdigest()==h,p.name
 return {'filename':p.name,'bytes':n,'sha256':h,'source':url,'anonymous':True}
layout=json.loads((base/'release-assets.json').read_text()); rec=[]
for r in layout['assets']:
 if '--runtime-only' in sys.argv and r['role']!='runtime':continue
 rec.append(get(r['url'],w/r['filename'],r['bytes'],r['sha256']))
(w/'publication-readback.json').write_text(json.dumps(rec,indent=2))
# verify root published public metadata against local exact expected metadata
for n in ['release-assets.json','SHA256SUMS']:
 p=w/n; url=layout['assets'][0]['url'].rsplit('/',1)[0]+'/'+n
 subprocess.run(['curl','-fLsS','--max-time','60',url,'-o',str(p)],check=True)
 if n=='release-assets.json':assert json.loads(p.read_text())==layout
 else:assert {ln.split(None,1)[1]:ln.split()[0] for ln in p.read_text().splitlines()}=={r['filename']:r['sha256'] for r in layout['assets']}
# Stage exact public accepted generic Factory Inspect product.
fi=w/'Factory_Inspect_v0.1.2.zip'
get('https://raw.githubusercontent.com/mthomasrn-afk/Software-Factory/main/Factory_Inspect_v0.1.2.zip',fi,10531,'b9117989c392bc23b5b05f200bc24da7dd955f334e5874f739e2470f10921059')
work=w/'context';work.mkdir()
with zipfile.ZipFile(fi) as z:
 assert len(set(z.namelist()))==len(z.namelist()); assert z.testzip() is None
 for n in z.namelist():
  p=pathlib.PurePosixPath(n);assert p.parts[0]=='Factory_Inspect_v0.1.2' and '..' not in p.parts and not p.is_absolute()
 z.extractall(work)
(work/'fixture.txt').write_bytes(b'factory-fixture\n')
(work/'workload.py').write_bytes((base/'workload.py').read_bytes())
# Exact .deb and OCI members from retained distributions.
engine=next(r for r in layout['assets'] if 'Execution_Substrate' in r['filename']); oci=next(r for r in layout['assets'] if 'Linux_OCI' in r['filename'])
with zipfile.ZipFile(w/engine['filename']) as z:
 m=json.loads(z.read('MANIFEST.json'))['members']
 for r in m: assert len(z.read(r['path']))==r['bytes'] and sha(z.read(r['path']))==r['sha256']
 # Exact signed APT chain. Trust anchor is the retained verified publisher key.
 for name in ['docker.gpg','InRelease','Packages.gz']:(w/name).write_bytes(z.read('identity/'+name))
 subprocess.run(['gpg','--batch','--yes','--dearmor','-o',str(w/'docker-keyring.gpg'),str(w/'docker.gpg')],check=True)
 g=subprocess.run(['gpgv','--status-fd','1','--keyring',str(w/'docker-keyring.gpg'),str(w/'InRelease')],check=True,capture_output=True,text=True)
 assert 'VALIDSIG' in g.stdout and '9DC858229FC7DD38854AE2D88D81803C0EBFCD88' in g.stdout
 (w/'apt-signature.txt').write_text(g.stdout+g.stderr)
 pkg=z.read('identity/Packages.gz'); rel=z.read('identity/InRelease').decode()
 assert any(ln.split()==[sha(pkg),str(len(pkg)),'stable/binary-amd64/Packages.gz'] for ln in rel.splitlines())
 catalog={}
 for block in gzip.decompress(pkg).decode().split('\n\n'):
  fields=dict(line.split(': ',1) for line in block.splitlines() if ': ' in line and not line.startswith(' '))
  if 'Filename' in fields:catalog[pathlib.PurePosixPath(fields['Filename']).name]=fields
 pk=[r for r in m if r['path'].startswith('packages/') and r['path'].endswith('.deb')]
 assert len(pk)==4
 for r in pk:
  b=z.read(r['path']);assert len(b)==r['bytes'] and sha(b)==r['sha256'];name=pathlib.PurePosixPath(r['path']).name
  assert catalog[name]['SHA256']==sha(b) and int(catalog[name]['Size'])==len(b)
  (w/name).write_bytes(b)
with zipfile.ZipFile(w/oci['filename']) as z:
 m=json.loads(z.read('MANIFEST.json'))['files']
 for r in m:assert len(z.read(r['path']))==r['bytes'] and sha(z.read(r['path']))==r['sha256']
 idx=json.loads(z.read('index.json'));assert len(idx['manifests'])==1
 def blob(d):
  h=d['digest'].split(':')[1]; b=z.read('blobs/sha256/'+h);assert len(b)==d['size'] and sha(b)==h;return b
 manifest=json.loads(blob(idx['manifests'][0]));config=blob(manifest['config']);conf=json.loads(config); diff=conf['rootfs']['diff_ids']
 config_name=sha(config)+'.json'; assert sha(config)=='3bab7aea4b4573f6c74f58295bf5427abb19480fcff0b9d06da582f842a69876'
 entries=[]; tar=w/'base-docker.tar'
 with tarfile.open(tar,'w') as t:
  def put(name,data):
   ti=tarfile.TarInfo(name);ti.size=len(data);ti.mode=0o644;t.addfile(ti,io.BytesIO(data))
  put(config_name,config)
  for i,(d,h) in enumerate(zip(manifest['layers'],diff)):
   data=gzip.decompress(blob(d));assert 'sha256:'+sha(data)==h
   n=f'layer-{i}/layer.tar';put(n,data);entries.append(n)
  assert len(entries)==len(manifest['layers'])==len(diff)
  put('manifest.json',json.dumps([{'Config':config_name,'RepoTags':['factory-python:local'],'Layers':entries}]).encode())
 (w/'base-identity.json').write_text(json.dumps({'config':'sha256:'+sha(config),'diff_ids':diff},indent=2))
(work/'Dockerfile').write_text('FROM factory-python:local\nWORKDIR /work\nCOPY . /work\nRUN python workload.py > /build-result.json\nCMD ["python","workload.py"]\n')
print('RELEASE STAGING VERIFIED',len(rec))
