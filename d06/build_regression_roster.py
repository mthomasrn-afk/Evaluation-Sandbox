#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build exact scoped roster from frozen ALM disclosed engineering code and examples,
not a submitted result population. Documentary preparation/check only."""
import ast,base64,gzip,hashlib,json,subprocess,sys
from pathlib import Path
COMMIT='4c56ebcffb819c51c30f9a67985ae56be9d120e4'
def git(p):return subprocess.check_output(['git','show',COMMIT+':'+p],cwd=Path(__file__).resolve().parents[1])
def H(b):return hashlib.sha256(b).hexdigest()
def CJ(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
src=git('alm/qualify_r2.py');ex=git('alm/Examples-R2.json.gz.b64');fi=git('alm/qualify.py')
expected={c['id']:c['expected'] for c in json.loads(gzip.decompress(base64.b64decode(ex)))['controls']}
# The R2 harness calls run/successor with literal labels and dict expectations.
# The only dynamic cases are the R1-01/R1-02 loop and R2 examples, as documented in source.
def literal_dict(a):
 return {k.arg:ast.literal_eval(k.value) for k in a.keywords}
tree=ast.parse(src);main=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=='main')
for x in ast.walk(main):
 if not isinstance(x,ast.Call) or not isinstance(x.func,ast.Name) or x.func.id not in ('run','successor') or not x.args or not isinstance(x.args[0],ast.Constant) or not isinstance(x.args[0].value,str):continue
 label=x.args[0].value;pos=3 if x.func.id=='run' else 7
 if len(x.args)>pos and isinstance(x.args[pos],ast.Call) and isinstance(x.args[pos].func,ast.Name) and x.args[pos].func.id=='dict':expected[label]=literal_dict(x.args[pos])
# Source loop emits these exact two baselines and stale controls; verify loop code is present.
assert "run('R1-02-control' if dep else lab+'-baseline'" in src.decode() and "expected_ids=['out','work'] if dep else ['work']" in src.decode()
expected.update({'R1-01-baseline':dict(disposition='READY_FOR_DISPOSAL'),'R1-02-control':dict(disposition='READY_FOR_DISPOSAL'),'R1-01':dict(disposition='INDETERMINATE',required_reason='EVIDENCE_STALE',invalidated_groups=['work'],reusable_group_bases=['out','qa','src']),'R1-02':dict(disposition='INDETERMINATE',required_reason='EVIDENCE_STALE',invalidated_groups=['out','work'],reusable_group_bases=['qa','src'])})
ft=ast.parse(fi)
comp=next(x for x in ft.body if isinstance(x,ast.FunctionDef) and x.name=='composition')
calls=[x for x in ast.walk(comp) if isinstance(x,ast.Call) and isinstance(x.func,ast.Name) and x.func.id=='invoke' and isinstance(x.args[0],ast.Constant) and x.args[0].value=='actual-fi-composition']
assert len(calls)==1;expected['actual-fi-composition']=literal_dict(calls[0].args[3])
out=dict(scope='Accepted SF-ALM-01 A03-R2 historical harness intervention; original disclosed roster, not universal denominator',commit=COMMIT,run_id='52194178213',hosts=['ubuntu-24.04','windows-2022'],source_pins={k:H(v) for k,v in [('alm/qualify_r2.py',src),('alm/Examples-R2.json.gz.b64',ex),('alm/qualify.py',fi)]},cases=expected)
sys.stdout.buffer.write(CJ(out)+b"\n")
