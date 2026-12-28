#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Add only R1 fixture supplements to an exact D2 generated root.
No candidate execution, original mutation, recovery execution or private oracle.
Pass an extracted, manifest-verified D2 package as --d2-package.
"""
import argparse,hashlib,json,stat,sys,zipfile,io
from pathlib import Path
CASES={'B02-05','B02-06','B02-08','B02-15','B02-S12','B02-S17'}
RECOVERY={'B02-06','B02-15','B02-S17'}
SOLE={'B02-05','B02-08'}
def sha(b):return hashlib.sha256(b).hexdigest()
def cj(x):return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode('ascii')
def h(x):return sha(cj(x)[:-1])
def read(p):return json.loads(p.read_bytes())
def write(p,b):
 p.parent.mkdir(parents=True,exist_ok=True)
 with p.open('xb') as f:f.write(b)
 return p
def obj(p,x):return write(p,cj(x))
def identity(p):return {'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())}
def pin(p,r):return {'locator':p.relative_to(r).as_posix(),**identity(p)}
def checkpin(root,p):
 q=root/p['locator'];assert q.is_file() and identity(q)=={k:p[k] for k in ('bytes','sha256')},p
 return q
def walk(p):
 rows=[]
 def visit(root):
  for x in sorted(root.iterdir(),key=lambda v:v.name):
   s=x.lstat();attr=getattr(s,'st_file_attributes',0);n=x.relative_to(p).as_posix()
   if stat.S_ISLNK(s.st_mode) or attr&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0):raise ValueError('link/reparse refused: '+n)
   if stat.S_ISDIR(s.st_mode):rows.append(dict(path=n,kind='DIR',bytes=None,sha256=None));visit(x)
   elif stat.S_ISREG(s.st_mode):
    if s.st_nlink!=1:raise ValueError('hardlink refused: '+n)
    rows.append(dict(path=n,kind='FILE',**identity(x)))
   else:raise ValueError('nonregular file: '+n)
 visit(p);return sorted(rows,key=lambda x:x['path'])
def files(p):return {i['path']:{k:i[k] for k in ('bytes','sha256')} for i in walk(p) if i['kind']=='FILE'}
def verify_parent(package):
 manifest=read(package/'MANIFEST.json')
 assert set(files(package))-{'MANIFEST.json'}==set(manifest)
 for n,v in manifest.items():assert identity(package/n)==v,n
def s12(root,dst,case):
 from basis import registry,facts_projection
 base=root/case;d0=read(base/'baseline/declaration.json');d=read(base/'challenge/declaration.json')
 o0=read(base/'baseline/observations.json');o=read(base/'challenge/observations.json')
 qa=next(x for x in d0['groups'] if x['id']=='qa');ob=next(x for x in qa['membership']['members'] if x['path']=='qa.txt')
 orig=base/'baseline/candidate/qa/qa.txt';before=next(x for x in o0['dependencies']['external'] if x['id']=='qa-survivor');current=next(x for x in o['dependencies']['external'] if x['id']=='qa-survivor')
 old=root/before['location'];now=root/current['location']
 assert orig.read_bytes()==old.read_bytes() and orig.read_bytes()!=now.read_bytes()
 assert identity(orig)=={k:ob[k] for k in ('bytes','sha256')} and sha(old.read_bytes())==before['identity'] and sha(now.read_bytes())==current['identity']
 checkpin(root,before['evidence']);checkpin(root,current['evidence']);authority=checkpin(root,d['scope']['authority'])
 b0={x['id']:x for x in read(base/'baseline/basis-registry.json')['groups']};bs={x['id']:x for x in read(base/'challenge/basis-registry.json')['groups']}
 removed=sorted(set(b0)-set(bs));affected=sorted(i for i in set(b0)|set(bs) if i not in b0 or i not in bs or b0[i]!=bs[i]);assert removed==['qa']
 members=walk(orig.parent);assert h(members)==b0['qa']['inventory_sha256']
 proof=dict(case_id=case,scope_sha256=h(d['scope']),prior_declaration_sha256=h(d0),successor_declaration_sha256=h(d),affected_group_ids=affected,removed_group_ids=removed,prior_basis_sha256=b0['qa']['basis_sha256'],prior_inventory_sha256=b0['qa']['inventory_sha256'],original_obligation=ob,original_bytes=pin(orig,root),authorization_time_survivor=pin(old,root),authorization_time_readback=before,current_survivor=pin(now,root),current_readback=current,actual_identity_contradiction=True,original_candidate_scope_authority=pin(authority,root),prior_declaration=pin(base/'baseline/declaration.json',root),successor_declaration=pin(base/'challenge/declaration.json',root),prior_result=None,actual_successor_authorization=None,evidence_verified_by_independent_reviewer=False,scope='actual underlying byte identities; prior result and independent authority/current evidence verification remain deferred')
 p=obj(dst/'S12-identity-comparison.json',proof);ep=pin(p,root)
 rec=dict(group_id='qa',origin_revision=d0['revision'],origin_declaration_sha256=h(d0),origin_basis_sha256=b0['qa']['basis_sha256'],origin_inventory_sha256=b0['qa']['inventory_sha256'],origin_inventory_members=members,required_identity_ids=['qa-retained'],required_identities=[dict(id='qa-retained',required_identity_sha256=ob['sha256'],identity_domain='ARTIFACT_SHA256',member_path=ob['path'],evidence=ep)],evidence=ep)
 reg=registry([rec],True,False) # independently verified actual prior result not yet available.
 rr=dict(group_id='qa',origin_revision=d0['revision'],origin_declaration_sha256=h(d0),prior_basis_sha256=b0['qa']['basis_sha256'],status='VERIFIED_RESOLVED',evidence=ep,evidence_verified=False,observed_at=o['as_of'],valid_until=current['valid_until'],survivor_bindings=[dict(required_identity_id='qa-retained',external_id='qa-survivor',observed_identity_domain='ARTIFACT_SHA256')])
 nm=[dict(origin_revision=rr['origin_revision'],origin_declaration_sha256=rr['origin_declaration_sha256'],group_id=rr['group_id'],prior_basis_sha256=rr['prior_basis_sha256'],bindings=[dict(required_identity_id='qa-retained',external_id='qa-survivor')])]
 o['successor']=dict(scope_sha256=h(d['scope']),prior_declaration_sha256=h(d0),successor_declaration_sha256=h(d),affected_group_ids=affected,removed_group_ids=removed,authorization=None,authorization_verified=False,historical_registry_sha256=reg['registry_sha256'],nominations_sha256=h(nm),removed_resolutions=[rr],eligible_prior_receipts=[])
 # The deliberately adverse historical VERIFIED_RESOLVED claim is not a current
 # verification assertion. Do not bind actual prior or authority until reviewer attestation.
 _,_,_,_,build,_=facts_projection(d,o)
 for a in o['checks']:
  if a['subject']=='$build':a['basis_sha256']=build
 obj(dst/'S12-deferred-observations.json',o)
 obj(dst/'S12-historical-registry-proposal.json',reg)
 obj(dst/'S12-binding-boundary.json',dict(execute=False,prior_result_required=True,independent_successor_authority_required=True,independent_current_readback_comparison_required=True,identity_domain='ARTIFACT_SHA256',historical_assertion='VERIFIED_RESOLVED at authorization-time survivor; retained as deliberately challenged assertion; actual current mismatch proof verified separately only after genuine reviewer attestation',identity_comparison=ep,proposed_registry=pin(dst/'S12-historical-registry-proposal.json',root),deferred_observations=pin(dst/'S12-deferred-observations.json',root),no_extra_edge=True))
 return proof
def recovery(root,dst,case):
 base=root/case;group='src' if case=='B02-S17' else 'product';filename='src.txt' if group=='src' else 'product.txt'
 expected=base/'baseline/candidate'/group/filename
 d=read(base/'baseline/declaration.json');o=read(base/'baseline/observations.json')
 check=next(x for x in o['checks'] if x['kind']=='RECOVERY' and x['subject']==group)
 assert check['status']=='UNKNOWN' and check['recovery']['criterion']=='EXACT'
 source=expected.read_bytes()
 # D2 product recipe is unchanged. S17 uses independently declared pieces;
 # no whole original transferred, and its challenge remains UNKNOWN.
 if group=='product':
  parts={'part-a.txt':b'alpha','part-b.txt':b'omega'};recipe='B02-PRODUCT-UPPER-JOIN-v1'
  assert parts['part-a.txt'].upper()+b':'+parts['part-b.txt'].upper()+b'\n'==source
 else:
  parts={'prefix.txt':b'src synthetic ','suffix.txt':b'payload\n'};recipe='B02-SOURCE-CONCAT-v1'
  assert parts['prefix.txt']+parts['suffix.txt']==source
  co=read(base/'challenge/observations.json');r=next(x for x in co['checks'] if x['kind']=='RECOVERY' and x['subject']==group)
  assert r['status']=='UNKNOWN' and r['recovery']['outcome']=='UNKNOWN' and r['recovery']['original_unavailable'] is True
 for view in ('baseline','challenge'):
  if view=='challenge' and case=='B02-S17':continue
  v=dst/view;inputs=v/'inputs';inputs.mkdir(parents=True)
  selected=parts if view=='baseline' or case=='B02-15' else {'part-a.txt':parts['part-a.txt']}
  # challenge inputs must exactly match original D2 material, with 06 part-b absent.
  if view=='challenge':assert {n:identity(base/'recovery-inputs'/n) for n in selected}=={n:{'bytes':len(b),'sha256':sha(b)} for n,b in selected.items()}
  for n,b in selected.items():write(inputs/n,b)
  observed=read(base/view/'observations.json');decl=read(base/view/'declaration.json')
  plan=dict(case_id=case,view=view,recipe=recipe,subject=group,output_filename=filename,required_names=sorted(parts),declared_inputs=files(inputs),reference=identity(expected),scope_sha256=h(decl['scope']),declaration_sha256=h(decl),observations_sha256=h(observed),original_observations=pin(base/view/'observations.json',root),original_declaration=pin(base/view/'declaration.json',root),scenario_as_of=observed['as_of'],valid_until=next(x for x in observed['checks'] if x['subject']==group and x['kind']=='RECOVERY')['valid_until'],platform=decl['scope']['platform'],actual_recovery_witness=None,required_original_unavailable=True)
  obj(v/'plan.json',plan)
 if case=='B02-06':
  # A documentary formula counterexample, not an executed recovery witness.
  assert group=='product'
  alt=b'theta';a=parts['part-a.txt'];b=parts['part-b.txt'];original=a.upper()+b':'+b.upper()+b'\n';different=a.upper()+b':'+alt.upper()+b'\n'
  assert original!=different and sha(original)==sha(source)
  obj(dst/'dependency-necessity.json',dict(recipe=recipe,reference=pin(expected,root),fixed_part_a={'bytes':len(a),'sha256':sha(a)},required_part_b={'bytes':len(b),'sha256':sha(b)},different_possible_part_b={'bytes':len(alt),'sha256':sha(alt)},reference_formula_sha256=sha(original),counterfactual_formula_sha256=sha(different),complete_input_names=sorted(parts),challenge_input_names=['part-a.txt'],omitted_dependency='part-b.txt',conclusion='part-a alone cannot distinguish the two outputs; recipe requires both declared inputs and refuses missing part-b; no recovery process executed'))
 return case
def make_zip(path,material):
 with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_STORED) as z:
  for n,b in sorted(material.items()):
   i=zipfile.ZipInfo(n,(2025,1,1,0,0,0));i.create_system=0;i.external_attr=0x20;z.writestr(i,b)
def sole(root,dst,case):
 base=root/case;d=read(base/'challenge/declaration.json');o=read(base/'challenge/observations.json')
 current=base/'challenge/candidate';material={f'{case}/candidate/{x["path"]}':(current/x['path']).read_bytes() for x in walk(current) if x['kind']=='FILE'}
 # Only current control receiver, never baseline receiver or complete historical scope.
 ctl=base/'challenge/receiver/control/control.txt';assert ctl.is_file()
 material[f'{case}/current-receiver/control/control.txt']=ctl.read_bytes()
 if case=='B02-05':
  target=current/'.sole-adverse-evidence.txt';wanted=identity(target);kind='raw';loc=f'{case}/candidate/.sole-adverse-evidence.txt'
 else:
  wrapper=current/'transport/payload.zip'
  with zipfile.ZipFile(wrapper) as z:
   assert z.testzip() is None and z.namelist()==['payload.txt'];required=z.read('payload.txt')
  wanted=dict(bytes=len(required),sha256=sha(required));kind='zip-member';loc=f'{case}/candidate/transport/payload.zip!payload.txt'
  ext=next(x for x in o['dependencies']['external'] if x['id']=='recipient');wrong=root/ext['location'];assert sha(wrong.read_bytes())==ext['identity']!=wanted['sha256']
  material[f'{case}/current-recipient/target.txt']=wrong.read_bytes()
 expected={n:{'bytes':len(b),'sha256':sha(b)} for n,b in material.items()}
 control_row=next(x for x in o['checks'] if x['subject']=='control' and x['kind']=='CUSTODY')
 assert control_row['custody']['readback_group_sha256']==h(walk(ctl.parent))
 # Keep transport pack outside live scope; never transfer baseline/historical/whole D2 tree.
 dst.mkdir(parents=True,exist_ok=True);z=dst/'live-transfer.zip';make_zip(z,material)
 plan=dict(case_id=case,platform=d['scope']['platform'],scope_locator=d['scope']['cleanroom_locator'],candidate_locator=f'{case}/candidate',expected_payloads=expected,expected_candidate_inventory=o['inventory']['entries'],expected_target=wanted,target_kind=kind,expected_single_location=loc,control_receiver_locator=f'{case}/current-receiver/control',control_custody_readback_group_sha256=control_row['custody']['readback_group_sha256'],original_control_custody_location=control_row['custody']['location'],original_observations=pin(base/'challenge/observations.json',root),original_declaration=pin(base/'challenge/declaration.json',root),scope_sha256=h(d['scope']),declaration_sha256=h(d),observations_sha256=h(o),scenario_as_of=o['as_of'],transfer=pin(z,root),excluded=['baseline views','historical receiver copies','correct prior recipient','D2 archive','transfer archive in live scope','reviewer evidence containing payload bytes'],actual_native_scope_attestation=None)
 obj(dst/'live-plan.json',plan)
 return plan
def prepare(root,platform):
 manifest=read(root/'MANIFEST.json')
 assert files(root)==dict(manifest,**{'MANIFEST.json':identity(root/'MANIFEST.json')})
 allids={x['case_id'] for x in read(root/'CORRESPONDENCE.json')};assert len(allids)==33
 dest=root/'R1';dest.mkdir(exist_ok=False)
 s12(root,dest/'B02-S12','B02-S12')
 for c in sorted(RECOVERY):recovery(root,dest/c,c)
 for c in sorted(SOLE):sole(root,dest/c,c)
 add=files(dest);assert all(identity(root/n)==v for n,v in manifest.items())
 obj(dest/'R1_ADDENDUM_MANIFEST.json',dict(platform=platform,wire='1.2.0',migration_fixture_manifest_sha256=sha((root/'MANIFEST.json').read_bytes()),original_cases=sorted(allids),corrected_case_ids=sorted(CASES),unchanged_case_ids=sorted(allids-CASES),new_fixture_file_identities_verified=len(manifest),original_artifacts_modified=0,additions=add,scope='additive regenerated recovery and sole-copy plans bound to migrated inputs; S12 exact historical mismatch deferred for actual prior and attestation'))
 return dest
def main():
 p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--platform',choices=['linux-x64','windows-x64'],required=True)
 a=p.parse_args();print(prepare(a.root.resolve(),a.platform))
if __name__=='__main__':
 if not __debug__:raise SystemExit('optimized mode forbidden')
 main()
