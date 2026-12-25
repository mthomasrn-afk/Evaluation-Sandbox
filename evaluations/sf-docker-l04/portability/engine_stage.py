"""Verify the exact previously accepted public Engine wrapper; extract only four package members."""
import hashlib,json,pathlib,sys,zipfile
w=pathlib.Path(sys.argv[1])
p=w/'engine.zip'
assert p.stat().st_size==75662121
assert hashlib.file_digest(p.open('rb'),'sha256').hexdigest()=='ca23004057522713d945c6dad090bb53259764833d721134deb1cff3085377bd'
with zipfile.ZipFile(p) as z:
 entries=json.loads(z.read('MANIFEST.json'))['members']
 for r in entries:
  b=z.read(r['path'])
  assert len(b)==r['bytes'] and hashlib.sha256(b).hexdigest()==r['sha256']
  if r['path'].startswith('packages/') and r['path'].endswith('.deb'):
   (w/pathlib.PurePosixPath(r['path']).name).write_bytes(b)
 assert len(list(w.glob('*.deb')))==4
print('EXACT_ENGINE_WRAPPER_AND_PACKAGES_VERIFIED',flush=True)
