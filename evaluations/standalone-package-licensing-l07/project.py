# SPDX-License-Identifier: MIT
"""Data-only legal review projection of a pinned wheel. No package code execution."""
import base64,csv,io,zipfile,hashlib,json,pathlib
def digest(b):return hashlib.sha256(b).hexdigest()
def build(src,dest,pin):
 src=pathlib.Path(src);dest=pathlib.Path(dest)
 if digest(src.read_bytes())!=pin['sha256']:raise ValueError('PUBLISHER_PIN_MISMATCH')
 removal={x['member']:x for x in pin['removed']}
 with zipfile.ZipFile(src) as z:
  if z.testzip() is not None:raise ValueError('INPUT_CRC')
  old={i.filename:z.read(i) for i in z.infolist() if not i.is_dir()}
  if len(old)!=len([i for i in z.infolist() if not i.is_dir()]):raise ValueError('DUPLICATE')
  for n,r in removal.items():
   if not(n.startswith('scipy/io/tests/data/') and n.endswith('.sav')) or digest(old[n])!=r['sha256'] or len(old[n])!=r['bytes']:raise ValueError('EXCLUSION_MISMATCH')
  actual={n for n in old if n.startswith('scipy/io/tests/data/') and n.endswith('.sav')}
  if actual!=set(removal):raise ValueError('EXCLUSION_COVERAGE')
  dist='scipy-1.16.3.dist-info/'
  record=dist+'RECORD';wh=dist+'WHEEL'
  data={n:b for n,b in old.items() if n not in removal and n!=record}
  if any(l.startswith(b'Build:') for l in data[wh].splitlines()):raise ValueError('BUILD_TAG_EXISTS')
  data[wh]=data[wh].rstrip(b'\n')+b'\nBuild: 1fixtureaudit\n'
  data[dist+'FIXTURE-EXCLUSION-NOTICE.txt']=b'Private licensing-review projection: 47 optional IDL SAV test fixtures removed. No retained functional implementation or native library changed. Original tests requiring excluded files are not supplied with a complete fixture set. No operational or redistribution acceptance.\n'
  f=io.StringIO(newline='');writer=csv.writer(f,lineterminator='\n')
  for n,b in sorted(data.items()):writer.writerow([n,'sha256='+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode(),len(b)])
  writer.writerow([record,'','']);data[record]=f.getvalue().encode()
  with zipfile.ZipFile(dest,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as q:
   for n,b in sorted(data.items()):
    i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED
    q.writestr(i,b,compresslevel=6)
 with zipfile.ZipFile(dest) as q:
  if q.testzip() or set(q.namelist())!=set(data):raise ValueError('OUTPUT_CRC_OR_MEMBERSHIP')
  for n,b in data.items():
   if q.read(n)!=b:raise ValueError('OUTPUT_BYTES')
  keep=[n for n in old if n not in removal and n not in (record,wh)]
  if any(old[n]!=q.read(n) for n in keep):raise ValueError('RETAINED_PAYLOAD_CHANGED')
  for n,h,v in csv.reader(io.StringIO(q.read(record).decode())):
   if n==record:continue
   b=q.read(n)
   if len(b)!=int(v) or h!='sha256='+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode():raise ValueError('RECORD_MISMATCH')
  payload={n:digest(q.read(n)) for n in sorted(q.namelist())}
 return {'filename':dest.name,'bytes':dest.stat().st_size,'sha256':digest(dest.read_bytes()),'retained_original_members':len(keep),'removed_count':len(removal),'removed':list(removal.values()),'payload_manifest_sha256':digest(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()),'native_members_unchanged':sum(n.endswith(('.pyd','.dll','.so')) or '.so.' in n for n in keep),'record_verified':True}
