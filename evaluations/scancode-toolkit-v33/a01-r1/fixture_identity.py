# SPDX-License-Identifier: MIT
from fixtures import create
import tempfile,pathlib,sys,json,zipfile,io,hashlib
with tempfile.TemporaryDirectory(prefix='synthetic_zip_') as t:
 root=pathlib.Path(t)
 a=create(root/'a');b=create(root/'b')
 if a['input_sha256']!=b['input_sha256']:raise RuntimeError('REPEAT_MISMATCH')
 with zipfile.ZipFile(root/'a'/'archives'/'outer.zip') as z:
  i=z.infolist()[0];inner=z.read(i)
 with zipfile.ZipFile(io.BytesIO(inner)) as f:
  j=f.infolist()[0];payload=f.read(j)
 if i.create_system!=3 or j.create_system!=3 or i.external_attr!=0o100644<<16 or j.external_attr!=0o100644<<16:raise RuntimeError('ZIP_NORMALIZATION_FAILURE')
 print('SC_FIXTURE_RECEIPT='+json.dumps({'fixture_identity':a['input_sha256'],'inner_payload_sha256':hashlib.sha256(payload).hexdigest(),'outer_system':i.create_system,'inner_system':j.create_system,'outer_mode':i.external_attr,'inner_mode':j.external_attr,'repeat':True},sort_keys=True,separators=(',',':')))
