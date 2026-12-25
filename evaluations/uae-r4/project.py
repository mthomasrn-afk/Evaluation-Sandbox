"""Deterministic private source correction for two known exact upstream test-only findings."""
import gzip,hashlib,io,json,pathlib,re,struct,tarfile,zipfile,copy
def sha(b):return hashlib.sha256(b).hexdigest()
def req(x,msg):
 if not x:raise RuntimeError(msg)
PINS={
 'rops-0.1.7':('b4beb52a5d008a707436d388c05e9fee9ae81039cce62813ee750918a13c0aaf','src/integration/aws_kms/private_key.rs','8cb73cf14a7723c121ccaab14be861903eddfc7e642e7c445ca536cd3d4f9547'),
 'astral_async_zip-0.0.22':('0f8508d09c6bc6abd42767d1d43c7702891691484875ce94f7997da1301d95e9','src/tests/read/cd/diff-085-sample.zip','4cdb6cc0068bb58707f4975547e4c766820377be44d11bfd51439e4f1e76f724')}
def patch_rops(raw):
 start=raw.index(b'#[cfg(feature = "test-utils")]')
 end=raw.index(b'#[cfg(test)]',start)
 pre,block,post=raw[:start],raw[start:end],raw[end:]
 hit=re.search(rb'id: "((?:AKIA|ASIA)[A-Z0-9]{16})"\.to_string\(\)',block);req(hit is not None,'exact mock id not found')
 secret=re.search(rb'secret: "([A-Za-z0-9/+=]{35,})"\.to_string\(\)',block);req(secret is not None,'exact mock secret not found')
 idv,secretv=hit.group(1),secret.group(1)
 req(block.count(idv)==2 and block.count(secretv)==2 and raw.count(idv)==2 and raw.count(secretv)==2,'unexpected occurrence count')
 new=block.replace(idv,b'SYNTHETIC_TEST_ID').replace(secretv,b'SYNTHETIC_TEST_SECRET_NOT_A_KEY')
 new=re.sub(rb'    // TODO\(XXX\): Access key .*?\n    // KMS key\. Use .*?\n',b'    // Synthetic offline placeholders only; no live AWS integration credential is supplied.\n',new,flags=re.S)
 req(b'SYNTHETIC_TEST_ID' in new and b'TODO(XXX): Access key' not in new,'projection comment')
 final=pre+new+post
 req(idv not in final and secretv not in final and not re.search(rb'(?:AKIA|ASIA)[A-Z0-9]{16}',final),'credential-shaped value remains')
 req(final.startswith(pre) and final.endswith(post),'runtime and test body changes')
 req(b'default.SYNTHETIC_TEST_ID.SYNTHETIC_TEST_SECRET_NOT_A_KEY' in final,'synthetic display')
 return final,{'scope':'feature-gated mock only; parser, display implementation and unit-test functions untouched; no live AWS KMS access or original value disclosure','replacement_occurrences':4}
def patch_zip(raw):
 z=zipfile.ZipFile(io.BytesIO(raw));i=z.infolist();req(len(i)==1 and i[0].flag_bits&1 and not struct.unpack_from('<H',raw,6)[0]&1,'original archive expected central-only encryption marking')
 f=io.BytesIO()
 payload=b'PUBLIC SYNTHETIC NEGATIVE FIXTURE\n'
 with zipfile.ZipFile(f,'w',compression=zipfile.ZIP_STORED) as z:
  info=zipfile.ZipInfo('fixture.txt',(2020,1,1,0,0,0));info.create_system=3;info.external_attr=0o644<<16;z.writestr(info,payload)
 plain=f.getvalue();b=bytearray(plain);cd=b.index(b'PK\x01\x02');b[cd+8]|=1
 req(not struct.unpack_from('<H',b,6)[0]&1 and struct.unpack_from('<H',b,cd+8)[0]&1,'synthetic central-only encrypted marking')
 req(zipfile.ZipFile(io.BytesIO(plain)).read('fixture.txt')==payload,'known unencrypted payload')
 z=zipfile.ZipFile(io.BytesIO(b));req(len(z.infolist())==1 and z.infolist()[0].flag_bits&1,'central parser oracle')
 try:z.read('fixture.txt')
 except RuntimeError:pass
 else:raise RuntimeError('negative encrypted-bit control did not reject')
 # Original dependent test flips local/central flags and method; verify structural transformation works.
 local=bytearray(b);local[8:10]=b'\0\0';local[cd+10:cd+12]=b'\0\0';local[6]|=1;local[cd+8]&=~1
 req(struct.unpack_from('<H',local,6)[0]&1 and not struct.unpack_from('<H',local,cd+8)[0]&1,'local-only marker transformation')
 return bytes(b),{'scope':'independently generated known public-safe plaintext bytes, intentionally malformed central-only encrypted flag, no actual encryption or unknown inner content. All existing tests and runtime code retained. Original not decrypted.','plaintext_sha256':sha(payload),'synthetic_structural_negative_control':'PASS','central_only_and_local_transform':'PASS'}
def project(key,source,target):
 presha,rel,memberhash=PINS[key];raw=source.read_bytes();req(sha(raw)==presha,'predecessor crate mismatch')
 with tarfile.open(fileobj=io.BytesIO(raw)) as t:
  items=t.getmembers();names=[m.name for m in items];req(len(names)==len(set(names)),'duplicate original members')
  targetname=key+'/'+rel;records={};before={};buffer=io.BytesIO()
  with tarfile.open(fileobj=buffer,mode='w',format=tarfile.PAX_FORMAT) as out:
   for m in items:
    body=t.extractfile(m).read() if m.isfile() else None
    if body is not None:before[m.name]={'bytes':len(body),'sha256':sha(body),'mode':m.mode}
    if m.name==targetname:
     req(body is not None and sha(body)==memberhash,'target preimage mismatch')
     new,witness=(patch_rops if key.startswith('rops') else patch_zip)(body)
     edit=copy.copy(m);edit.size=len(new);out.addfile(edit,io.BytesIO(new));records={'path':rel,'preimage':sha(body),'postimage':sha(new),'old_bytes':len(body),'new_bytes':len(new),'witness':witness}
    else:out.addfile(copy.copy(m),io.BytesIO(body) if body is not None else None)
 req(bool(records),'target missing')
 target.write_bytes(gzip.compress(buffer.getvalue(),compresslevel=9,mtime=0))
 with tarfile.open(target) as t:
  after={m.name:{'bytes':m.size,'sha256':sha(t.extractfile(m).read()),'mode':m.mode} for m in t if m.isfile()};req([m.name for m in t.getmembers()]==names,'membership changed')
 req(set(before)==set(after) and [n for n in before if before[n]!=after[n]]==[targetname],'unplanned changes')
 req(all(before[n]['mode']==after[n]['mode'] for n in before),'mode changed')
 return {'crate':key,'predecessor':{'sha256':presha,'bytes':len(raw)},'successor':{'filename':target.name,'sha256':sha(target.read_bytes()),'bytes':target.stat().st_size},'changed':records,'unchanged_regular_members':len(before)-1,'source_authenticity':'derived Factory test-only source projection, not registry original or newly signed release'}
if __name__=='__main__':
 import sys
 key,src,dst=sys.argv[1:];print(json.dumps(project(key,pathlib.Path(src),pathlib.Path(dst)),sort_keys=True))
