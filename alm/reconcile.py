#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Pure SF-ALM-01 lifecycle reconciliation, wire/basis 1.1.0.
Inputs are adapter-verified observations, never independently discovered here.
No storage, external access or destructive operations.
"""
import argparse,datetime,hashlib,json,re,sys
from pathlib import Path
V='1.1.0'
def canonical(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def H(x): return hashlib.sha256(canonical(x)).hexdigest()
def strict_pairs(pairs):
 d={}
 for k,v in pairs:
  if k in d: raise ValueError('duplicate key')
  d[k]=v
 return d
def bad_number(x): raise ValueError('noninteger number')
def read(p):
 x=json.loads(Path(p).read_bytes().decode('utf-8'),object_pairs_hook=strict_pairs,parse_float=bad_number,parse_constant=bad_number)
 def check(v):
  if isinstance(v,str):v.encode('utf-8','strict')
  elif isinstance(v,dict):
   for k,w in v.items():check(k);check(w)
  elif isinstance(v,list):
   for w in v:check(w)
 check(x); return x
# Fixed wire 1.1.0 input field predicates, generated once from exact frozen contract; no runtime schema engine.
def fields(x,required,allowed): return set(required)<=set(x)<=set(allowed)
def shape_check(x):
    return (isinstance(x,dict) and fields(x,('subject', 'kind', 'basis_sha256', 'status', 'observed_at', 'valid_until', 'evidence', 'custody', 'recovery', 'delivery'),('basis_sha256', 'custody', 'delivery', 'evidence', 'kind', 'observed_at', 'recovery', 'status', 'subject', 'valid_until')) and ((type(x['basis_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['basis_sha256']) is not None)) and ((shape_custody(x['custody']) or x['custody'] is None)) and ((shape_delivery(x['delivery']) or x['delivery'] is None)) and (shape_pin(x['evidence'])) and (type(x['kind']) is str and x['kind'] in ('IDENTITY', 'CUSTODY', 'RECOVERY', 'DELIVERY', 'QUALIFICATION', 'ADVERSE_PRESERVATION', 'CONTINUITY', 'LEGAL', 'EXCEPTION')) and ((type(x['observed_at']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['observed_at']) is not None)) and ((shape_recovery(x['recovery']) or x['recovery'] is None)) and (type(x['status']) is str and x['status'] in ('PASS', 'FAIL', 'UNKNOWN')) and ((type(x['subject']) is str and len(x['subject'])>=1)) and (((type(x['valid_until']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['valid_until']) is not None) or x['valid_until'] is None)) and (not (x['kind'] == 'CUSTODY') or ((type(x['valid_until']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['valid_until']) is not None))))
def shape_checkpoint(x):
    return (isinstance(x,dict) and fields(x,('stage', 'attempt', 'receipt', 'previous_receipt_sha256', 'scope_sha256', 'declaration_sha256', 'status', 'effect', 'bindings', 'adjudication', 'receipt_verified', 'manifest_bindings'),('adjudication', 'attempt', 'bindings', 'declaration_sha256', 'effect', 'manifest_bindings', 'previous_receipt_sha256', 'receipt', 'receipt_verified', 'scope_sha256', 'stage', 'status')) and ((shape_pin(x['adjudication']) or x['adjudication'] is None)) and ((type(x['attempt']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['attempt']) is not None)) and ((type(x['bindings']) is list and all((isinstance(item_13,dict) and fields(item_13,('group_id', 'basis_sha256'),('basis_sha256', 'group_id')) and ((type(item_13['basis_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',item_13['basis_sha256']) is not None)) and ((type(item_13['group_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_13['group_id']) is not None))) for item_13 in x['bindings']))) and ((type(x['declaration_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['declaration_sha256']) is not None)) and (type(x['effect']) is str and x['effect'] in ('CONFIRMED', 'NONE', 'UNCERTAIN')) and ((type(x['manifest_bindings']) is list and all(shape_manifest_binding(item_22) for item_22 in x['manifest_bindings']))) and (((type(x['previous_receipt_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['previous_receipt_sha256']) is not None) or x['previous_receipt_sha256'] is None)) and (shape_pin(x['receipt'])) and ((type(x['receipt_verified']) is bool)) and ((type(x['scope_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['scope_sha256']) is not None)) and ((type(x['stage']) is int and x['stage']>=0 and x['stage']<=6)) and (type(x['status']) is str and x['status'] in ('COMPLETED', 'BLOCKED', 'INDETERMINATE', 'FAILED_CONTAINED', 'SKIPPED_AUTHORIZED')))
def shape_custody(x):
    return (isinstance(x,dict) and fields(x,('location', 'outside_cleanroom', 'durable', 'readback_group_sha256'),('durable', 'location', 'outside_cleanroom', 'readback_group_sha256')) and (((type(x['durable']) is bool) or x['durable'] is None)) and ((type(x['location']) is str and len(x['location'])>=1)) and (((type(x['outside_cleanroom']) is bool) or x['outside_cleanroom'] is None)) and (((type(x['readback_group_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['readback_group_sha256']) is not None) or x['readback_group_sha256'] is None)))
def shape_declaration(x):
    return (isinstance(x,dict) and fields(x,('kind', 'version', 'scope', 'revision', 'freshness_seconds', 'defaults', 'groups', 'protected_ids', 'build_checks'),('build_checks', 'defaults', 'freshness_seconds', 'groups', 'kind', 'protected_ids', 'revision', 'scope', 'version')) and ((type(x['build_checks']) is list and all(type(item_17) is str and item_17 in ('IDENTITY', 'CUSTODY', 'RECOVERY', 'DELIVERY', 'QUALIFICATION', 'ADVERSE_PRESERVATION', 'CONTINUITY', 'LEGAL', 'EXCEPTION') for item_17 in x['build_checks']))) and ((type(x['defaults']) is list and all(shape_default(item_13) for item_13 in x['defaults']))) and ((type(x['freshness_seconds']) is int and x['freshness_seconds']>=1)) and ((type(x['groups']) is list and all(shape_group(item_11) for item_11 in x['groups']))) and (x['kind'] == 'lifecycle-declaration') and ((type(x['protected_ids']) is list and all((type(item_18) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_18) is not None) for item_18 in x['protected_ids']))) and ((type(x['revision']) is int and x['revision']>=1)) and (shape_scope(x['scope'])) and (x['version'] == '1.1.0'))
def shape_default(x):
    return (isinstance(x,dict) and fields(x,('level', 'role', 'checks'),('checks', 'level', 'role', 'treatment')) and ((type(x['checks']) is list and all(type(item_11) is str and item_11 in ('IDENTITY', 'CUSTODY', 'RECOVERY', 'DELIVERY', 'QUALIFICATION', 'ADVERSE_PRESERVATION', 'CONTINUITY', 'LEGAL', 'EXCEPTION') for item_11 in x['checks']))) and (type(x['level']) is str and x['level'] in ('TEMPLATE', 'PROJECT')) and (type(x['role']) is str and x['role'] in ('SOURCE', 'CONFIG', 'DEPENDENCY_DEFINITION', 'DEPENDENCY_ASSET', 'ACCEPTED_PRODUCT', 'QUALIFICATION', 'INTERMEDIATE', 'INSTALLATION', 'CACHE', 'ROUTINE_LOG', 'ADVERSE', 'TRANSPORT', 'CONTINUITY', 'UNEXPECTED')) and ('treatment' not in x or (type(x['treatment']) is str and x['treatment'] in ('RETAIN', 'DISPOSABLE', 'DELIVERY_PENDING', 'REVIEW'))))
def shape_delivery(x):
    return (isinstance(x,dict) and fields(x,('payload_map', 'all_required_payloads_matched', 'destinations', 'exact_wrapper_required', 'wrapper_identity_match'),('all_required_payloads_matched', 'destinations', 'exact_wrapper_required', 'payload_map', 'wrapper_identity_match')) and ((type(x['all_required_payloads_matched']) is bool)) and ((type(x['destinations']) is list and all((type(item_17) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_17) is not None) for item_17 in x['destinations']))) and ((type(x['exact_wrapper_required']) is bool)) and (shape_pin(x['payload_map'])) and (((type(x['wrapper_identity_match']) is bool) or x['wrapper_identity_match'] is None)))
def shape_dependency_scope(x):
    return (isinstance(x,dict) and fields(x,('scope_id', 'projects', 'complete_inbound', 'complete_outbound', 'complete_protected', 'external', 'edges', 'unresolved', 'evidence', 'observed_at', 'valid_until'),('complete_inbound', 'complete_outbound', 'complete_protected', 'edges', 'evidence', 'external', 'observed_at', 'projects', 'scope_id', 'unresolved', 'valid_until')) and ((type(x['complete_inbound']) is bool)) and ((type(x['complete_outbound']) is bool)) and ((type(x['complete_protected']) is bool)) and ((type(x['edges']) is list and all(shape_edge(item_10) for item_10 in x['edges']))) and (shape_pin(x['evidence'])) and ((type(x['external']) is list and all(shape_external(item_13) for item_13 in x['external']))) and ((type(x['observed_at']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['observed_at']) is not None)) and ((type(x['projects']) is list and all((type(item_13) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_13) is not None) for item_13 in x['projects']))) and ((type(x['scope_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['scope_id']) is not None)) and ((type(x['unresolved']) is list and all((type(item_15) is str and len(item_15)>=1) for item_15 in x['unresolved']))) and (((type(x['valid_until']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['valid_until']) is not None) or x['valid_until'] is None)))
def shape_edge(x):
    return (isinstance(x,dict) and fields(x,('consumer', 'target', 'target_identity'),('consumer', 'target', 'target_identity')) and ((type(x['consumer']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['consumer']) is not None)) and ((type(x['target']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['target']) is not None)) and (((type(x['target_identity']) is str and re.fullmatch('^[0-9a-f]{64}$',x['target_identity']) is not None) or x['target_identity'] is None)))
def shape_expected_member(x):
    return (isinstance(x,dict) and fields(x,('path', 'kind'),('bytes', 'kind', 'path', 'sha256')) and ('bytes' not in x or ((type(x['bytes']) is int and x['bytes']>=0))) and (type(x['kind']) is str and x['kind'] in ('FILE', 'DIR')) and ((type(x['path']) is str and len(x['path'])>=1)) and ('sha256' not in x or ((type(x['sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['sha256']) is not None))))
def shape_external(x):
    return (isinstance(x,dict) and fields(x,('id', 'project_id', 'identity', 'location', 'inside_cleanroom', 'state', 'observed_at', 'valid_until', 'evidence', 'durable'),('durable', 'evidence', 'id', 'identity', 'inside_cleanroom', 'location', 'observed_at', 'project_id', 'state', 'valid_until')) and (((type(x['durable']) is bool) or x['durable'] is None)) and (shape_pin(x['evidence'])) and ((type(x['id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['id']) is not None)) and (((type(x['identity']) is str and re.fullmatch('^[0-9a-f]{64}$',x['identity']) is not None) or x['identity'] is None)) and (((type(x['inside_cleanroom']) is bool) or x['inside_cleanroom'] is None)) and (((type(x['location']) is str and len(x['location'])>=1) or x['location'] is None)) and ((type(x['observed_at']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['observed_at']) is not None)) and ((type(x['project_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['project_id']) is not None)) and (type(x['state']) is str and x['state'] in ('VERIFIED', 'MISSING', 'UNKNOWN', 'INACCESSIBLE')) and ((type(x['valid_until']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['valid_until']) is not None)))
def shape_group(x):
    return (isinstance(x,dict) and fields(x,('id', 'role', 'root', 'stage', 'membership', 'override', 'depends_on', 'recovery_policy'),('depends_on', 'id', 'membership', 'override', 'recovery_policy', 'role', 'root', 'stage')) and ((type(x['depends_on']) is list and all((type(item_15) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_15) is not None) for item_15 in x['depends_on']))) and ((type(x['id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['id']) is not None)) and (shape_membership(x['membership'])) and (((isinstance(x['override'],dict) and fields(x['override'],('checks', 'adjudication'),('adjudication', 'checks', 'treatment')) and ((shape_pin(x['override']['adjudication']) or x['override']['adjudication'] is None)) and ((type(x['override']['checks']) is list and all(type(item_23) is str and item_23 in ('IDENTITY', 'CUSTODY', 'RECOVERY', 'DELIVERY', 'QUALIFICATION', 'ADVERSE_PRESERVATION', 'CONTINUITY', 'LEGAL', 'EXCEPTION') for item_23 in x['override']['checks']))) and ('treatment' not in x['override'] or (type(x['override']['treatment']) is str and x['override']['treatment'] in ('RETAIN', 'DISPOSABLE', 'DELIVERY_PENDING', 'REVIEW')))) or x['override'] is None)) and (type(x['recovery_policy']) is str and x['recovery_policy'] in ('NONE', 'EXACT_OFFLINE', 'EXACT', 'SEMANTIC_OFFLINE', 'SEMANTIC')) and (type(x['role']) is str and x['role'] in ('SOURCE', 'CONFIG', 'DEPENDENCY_DEFINITION', 'DEPENDENCY_ASSET', 'ACCEPTED_PRODUCT', 'QUALIFICATION', 'INTERMEDIATE', 'INSTALLATION', 'CACHE', 'ROUTINE_LOG', 'ADVERSE', 'TRANSPORT', 'CONTINUITY', 'UNEXPECTED')) and ((type(x['root']) is str and len(x['root'])>=1)) and ((type(x['stage']) is int and x['stage']>=0 and x['stage']<=6)))
def shape_inventory(x):
    return (isinstance(x,dict) and fields(x,('scope_sha256', 'observed_at', 'complete', 'hidden_included', 'links_not_followed', 'entry_count', 'errors', 'entries', 'evidence'),('complete', 'entries', 'entry_count', 'errors', 'evidence', 'hidden_included', 'links_not_followed', 'observed_at', 'scope_sha256')) and ((type(x['complete']) is bool)) and ((type(x['entries']) is list and all(shape_member(item_12) for item_12 in x['entries']))) and ((type(x['entry_count']) is int and x['entry_count']>=0)) and ((type(x['errors']) is list and all((type(item_11) is str and len(item_11)>=1) for item_11 in x['errors']))) and (shape_pin(x['evidence'])) and ((type(x['hidden_included']) is bool)) and ((type(x['links_not_followed']) is bool)) and ((type(x['observed_at']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['observed_at']) is not None)) and ((type(x['scope_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['scope_sha256']) is not None)))
def shape_manifest(x):
    return (isinstance(x,dict) and fields(x,('slot', 'group_id', 'complete', 'producer_stage', 'entries', 'evidence'),('complete', 'entries', 'evidence', 'group_id', 'producer_stage', 'slot')) and ((type(x['complete']) is bool)) and ((type(x['entries']) is list and all(shape_member(item_12) for item_12 in x['entries']))) and (shape_pin(x['evidence'])) and ((type(x['group_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['group_id']) is not None)) and ((type(x['producer_stage']) is int and x['producer_stage']>=0 and x['producer_stage']<=6)) and ((type(x['slot']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['slot']) is not None)))
def shape_manifest_binding(x):
    return (isinstance(x,dict) and fields(x,('group_id', 'slot', 'producer_stage', 'complete', 'evidence', 'membership_sha256'),('complete', 'evidence', 'group_id', 'membership_sha256', 'producer_stage', 'slot')) and ((type(x['complete']) is bool)) and (shape_pin(x['evidence'])) and ((type(x['group_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['group_id']) is not None)) and ((type(x['membership_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['membership_sha256']) is not None)) and ((type(x['producer_stage']) is int and x['producer_stage']>=0 and x['producer_stage']<=6)) and ((type(x['slot']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['slot']) is not None)))
def shape_member(x):
    return (isinstance(x,dict) and fields(x,('path', 'kind', 'bytes', 'sha256'),('bytes', 'kind', 'path', 'sha256')) and (((type(x['bytes']) is int and x['bytes']>=0) or x['bytes'] is None)) and (type(x['kind']) is str and x['kind'] in ('FILE', 'DIR', 'LINK', 'OTHER')) and ((type(x['path']) is str and len(x['path'])>=1)) and (((type(x['sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['sha256']) is not None) or x['sha256'] is None)))
def shape_membership(x):
    return (isinstance(x,dict) and fields(x,('mode', 'min', 'max', 'members', 'manifest_slot'),('manifest_slot', 'max', 'members', 'min', 'mode')) and (((type(x['manifest_slot']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['manifest_slot']) is not None) or x['manifest_slot'] is None)) and ((type(x['max']) is int and x['max']>=0)) and ((type(x['members']) is list and all(shape_expected_member(item_12) for item_12 in x['members']))) and ((type(x['min']) is int and x['min']>=0)) and (type(x['mode']) is str and x['mode'] in ('EXACT', 'MANIFEST')))
def shape_observations(x):
    return (isinstance(x,dict) and fields(x,('kind', 'version', 'scope_sha256', 'declaration_sha256', 'as_of', 'execution', 'inventory', 'manifests', 'dependencies', 'checkpoints', 'prior', 'checks', 'successor'),('as_of', 'checkpoints', 'checks', 'declaration_sha256', 'dependencies', 'execution', 'inventory', 'kind', 'manifests', 'prior', 'scope_sha256', 'successor', 'version')) and ((type(x['as_of']) is str and re.fullmatch('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$',x['as_of']) is not None)) and ((type(x['checkpoints']) is list and all(shape_checkpoint(item_16) for item_16 in x['checkpoints']))) and ((type(x['checks']) is list and all(shape_check(item_11) for item_11 in x['checks']))) and ((type(x['declaration_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['declaration_sha256']) is not None)) and (shape_dependency_scope(x['dependencies'])) and (type(x['execution']) is str and x['execution'] in ('COMPLETED', 'ABANDONED', 'IN_PROGRESS', 'INTERRUPTED')) and (shape_inventory(x['inventory'])) and (x['kind'] == 'lifecycle-observations') and ((type(x['manifests']) is list and all(shape_manifest(item_14) for item_14 in x['manifests']))) and ((shape_prior(x['prior']) or x['prior'] is None)) and ((type(x['scope_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['scope_sha256']) is not None)) and ((shape_successor(x['successor']) or x['successor'] is None)) and (x['version'] == '1.1.0'))
def shape_pin(x):
    return (isinstance(x,dict) and fields(x,('locator', 'bytes', 'sha256'),('bytes', 'locator', 'sha256')) and ((type(x['bytes']) is int and x['bytes']>=0)) and ((type(x['locator']) is str and len(x['locator'])>=1)) and ((type(x['sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['sha256']) is not None)))
def shape_prior(x):
    return (isinstance(x,dict) and fields(x,('result', 'scope_sha256', 'declaration_sha256', 'groups', 'verified', 'version', 'declaration_revision'),('declaration_revision', 'declaration_sha256', 'groups', 'result', 'scope_sha256', 'verified', 'version')) and ((type(x['declaration_revision']) is int and x['declaration_revision']>=1)) and ((type(x['declaration_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['declaration_sha256']) is not None)) and ((type(x['groups']) is list and all((isinstance(item_11,dict) and fields(item_11,('id', 'basis_sha256', 'local_basis_sha256'),('basis_sha256', 'id', 'local_basis_sha256')) and ((type(item_11['basis_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',item_11['basis_sha256']) is not None)) and ((type(item_11['id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_11['id']) is not None)) and (((type(item_11['local_basis_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',item_11['local_basis_sha256']) is not None) or item_11['local_basis_sha256'] is None))) for item_11 in x['groups']))) and (shape_pin(x['result'])) and ((type(x['scope_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['scope_sha256']) is not None)) and ((type(x['verified']) is bool)) and (x['version'] == '1.1.0'))
def shape_recovery(x):
    return (isinstance(x,dict) and fields(x,('fresh_isolated', 'original_unavailable', 'offline_required', 'offline_proven', 'declared_inputs_only', 'criterion', 'outcome'),('criterion', 'declared_inputs_only', 'fresh_isolated', 'offline_proven', 'offline_required', 'original_unavailable', 'outcome')) and (type(x['criterion']) is str and x['criterion'] in ('EXACT', 'ACCEPTED_SEMANTIC')) and (((type(x['declared_inputs_only']) is bool) or x['declared_inputs_only'] is None)) and (((type(x['fresh_isolated']) is bool) or x['fresh_isolated'] is None)) and (((type(x['offline_proven']) is bool) or x['offline_proven'] is None)) and ((type(x['offline_required']) is bool)) and (((type(x['original_unavailable']) is bool) or x['original_unavailable'] is None)) and (type(x['outcome']) is str and x['outcome'] in ('PASS', 'FAIL', 'UNKNOWN')))
def shape_removed_resolution(x):
    return (isinstance(x,dict) and fields(x,('group_id', 'prior_basis_sha256', 'status', 'evidence', 'surviving_external_ids'),('evidence', 'group_id', 'prior_basis_sha256', 'status', 'surviving_external_ids')) and ((shape_pin(x['evidence']) or x['evidence'] is None)) and ((type(x['group_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['group_id']) is not None)) and ((type(x['prior_basis_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['prior_basis_sha256']) is not None)) and (type(x['status']) is str and x['status'] in ('VERIFIED_RESOLVED', 'UNRESOLVED', 'UNKNOWN')) and ((type(x['surviving_external_ids']) is list and all((type(item_27) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_27) is not None) for item_27 in x['surviving_external_ids']))))
def shape_scope(x):
    return (isinstance(x,dict) and fields(x,('project_id', 'build_id', 'cleanroom_id', 'cleanroom_locator', 'platform', 'authority', 'dependency_scope_id'),('authority', 'build_id', 'cleanroom_id', 'cleanroom_locator', 'dependency_scope_id', 'platform', 'project_id')) and (shape_pin(x['authority'])) and ((type(x['build_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['build_id']) is not None)) and ((type(x['cleanroom_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['cleanroom_id']) is not None)) and ((type(x['cleanroom_locator']) is str and len(x['cleanroom_locator'])>=1)) and ((type(x['dependency_scope_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['dependency_scope_id']) is not None)) and (type(x['platform']) is str and x['platform'] in ('windows-x64', 'linux-x64')) and ((type(x['project_id']) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',x['project_id']) is not None)))
def shape_successor(x):
    return (isinstance(x,dict) and fields(x,('scope_sha256', 'prior_declaration_sha256', 'successor_declaration_sha256', 'affected_group_ids', 'removed_group_ids', 'authorization', 'verified', 'removed_resolutions', 'eligible_prior_receipts'),('affected_group_ids', 'authorization', 'eligible_prior_receipts', 'prior_declaration_sha256', 'removed_group_ids', 'removed_resolutions', 'scope_sha256', 'successor_declaration_sha256', 'verified')) and ((type(x['affected_group_ids']) is list and all((type(item_23) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_23) is not None) for item_23 in x['affected_group_ids']))) and (shape_pin(x['authorization'])) and ((type(x['eligible_prior_receipts']) is list and all((isinstance(item_28,dict) and fields(item_28,('stage', 'receipt'),('receipt', 'stage')) and (shape_pin(item_28['receipt'])) and ((type(item_28['stage']) is int and item_28['stage']>=0 and item_28['stage']<=6))) for item_28 in x['eligible_prior_receipts']))) and ((type(x['prior_declaration_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['prior_declaration_sha256']) is not None)) and ((type(x['removed_group_ids']) is list and all((type(item_22) is str and re.fullmatch('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$',item_22) is not None) for item_22 in x['removed_group_ids']))) and ((type(x['removed_resolutions']) is list and all(shape_removed_resolution(item_24) for item_24 in x['removed_resolutions']))) and ((type(x['scope_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['scope_sha256']) is not None)) and ((type(x['successor_declaration_sha256']) is str and re.fullmatch('^[0-9a-f]{64}$',x['successor_declaration_sha256']) is not None)) and ((type(x['verified']) is bool)))

def stamp(s):return datetime.datetime.strptime(s,'%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)
def safe(p,root=False):
 if p=='.':return root
 if not p or any(ord(c)<32 or ord(c)>126 or c in '\\<>:"|?*' for c in p):return False
 for c in p.split('/'):
  if not c or c in ('.','..') or c.endswith((' ','.')):return False
  if re.fullmatch(r'CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]|CONIN\$|CONOUT\$',c.split('.')[0],re.I):return False
 return True
def duplicate(L):return len(L)!=len(set(L))
def result(d=None,o=None):
 return dict(kind='lifecycle-result',version=V,scope_sha256=H(d['scope']) if d else None,declaration_sha256=H(d) if d else None,observations_sha256=H(o) if o else None,as_of=o['as_of'] if o else None,disposition='INDETERMINATE',groups=[],changed_groups=[],invalidated_groups=[],earliest_incomplete_stage=None,resume='HOLD_REVIEW',reasons=[],destructive_action=False)
ROLES={
 'SOURCE':('RETAIN',('CUSTODY',)), 'CONFIG':('RETAIN',('CUSTODY',)), 'DEPENDENCY_DEFINITION':('RETAIN',('CUSTODY',)),
 'DEPENDENCY_ASSET':('RETAIN',('CUSTODY',)), 'ACCEPTED_PRODUCT':('REVIEW',('QUALIFICATION',)),
 'QUALIFICATION':('RETAIN',('CUSTODY','QUALIFICATION')), 'ADVERSE':('RETAIN',('CUSTODY','ADVERSE_PRESERVATION')),
 'CONTINUITY':('RETAIN',('CUSTODY','CONTINUITY')), 'INTERMEDIATE':('DISPOSABLE',()), 'ROUTINE_LOG':('DISPOSABLE',()),
 'INSTALLATION':('DISPOSABLE',('RECOVERY',)), 'CACHE':('DISPOSABLE',('RECOVERY',)), 'TRANSPORT':('DELIVERY_PENDING',('DELIVERY',)),
 'UNEXPECTED':('REVIEW',('EXCEPTION',))}
def calculate(d,o):
 r=result(d,o); reasons=[]; earliest=[]; scope=r['scope_sha256']; decl=r['declaration_sha256']; now=stamp(o['as_of'])
 def reason(code,sub='$build',blocked=False,stage=None,refs=()):
  item=dict(code=code,severity='BLOCKED' if blocked else 'INDETERMINATE',subject=sub,refs=sorted(set(refs or ('/observations',))))
  if item not in reasons:reasons.append(item)
  earliest.append(6 if stage is None else stage)
 def fresh(t,sub,stage):
  try:
   a=stamp(t['observed_at']);u=stamp(t['valid_until']) if t.get('valid_until') is not None else None
   good=(a<=now and (now-a).total_seconds()<=d['freshness_seconds'] and (u is None or a<=now<=u))
  except ValueError:good=False
  if not good:reason('EVIDENCE_STALE',sub,stage=stage)
  return good
 if o['scope_sha256']!=scope or o['declaration_sha256']!=decl or o['inventory']['scope_sha256']!=scope:
  reason('SCOPE_MISMATCH',blocked=True,stage=0,refs=('/observations/scope_sha256','/observations/declaration_sha256','/observations/inventory/scope_sha256'))
 if duplicate([g['id'] for g in d['groups']]) or duplicate(d['protected_ids']) or duplicate(d['build_checks']):reason('DECLARATION_CONFLICT',blocked=True,stage=1,refs=('/declaration/groups',))
 groups={g['id']:g for g in d['groups']}; ids=set(groups)
 dp=o['dependencies']; checkpoints=o['checkpoints']; cp_by={c['stage']:c for c in checkpoints}
 due={i for i,g in groups.items() if any(c['stage']>=g['stage'] and c['receipt_verified'] and c['scope_sha256']==scope and (c['declaration_sha256']==decl or (o['successor'] is not None and o['successor']['verified'] and c['declaration_sha256']==o['successor']['prior_declaration_sha256'])) and c['status'] in ('COMPLETED','SKIPPED_AUTHORIZED') for c in checkpoints)}
 if duplicate([c['stage'] for c in checkpoints]):reason('CHECKPOINT_CONFLICT',blocked=True,stage=0,refs=('/observations/checkpoints',))
 # Stage evidence affects whether omission is an established fact, not whether future output exists.
 def missing(code,i,stage):
  if i not in due and o['execution'] in ('IN_PROGRESS','INTERRUPTED'):reason('CHECKPOINT_INCOMPLETE',i,stage=stage)
  else:reason(code,i,blocked=i in due,stage=stage)
 defaults={}
 for row in d['defaults']:
  k=(row['level'],row['role'])
  if k in defaults or duplicate(row['checks']):reason('DECLARATION_CONFLICT',blocked=True,stage=1,refs=('/declaration/defaults',))
  defaults[k]=row
 roots=[g['root'] for g in groups.values() if g['root']!='.']
 if duplicate(roots) or list(g['root'] for g in groups.values()).count('.')>1 or any(a!=b and (a.startswith(b+'/') or b.startswith(a+'/')) for a in roots for b in roots):
  reason('DECLARATION_CONFLICT',blocked=True,stage=1,refs=('/declaration/groups',))
 # Deterministic graph scope and declared dependencies.
 ex={x['id']:x for x in dp['external']}
 if duplicate([x['id'] for x in dp['external']]) or ids&set(ex) or duplicate(dp['projects']) or duplicate(dp['unresolved']):reason('DEPENDENCY_UNRESOLVED',blocked=True,stage=0,refs=('/observations/dependencies',))
 scope_current=fresh(dp,'$build',0)
 scope_complete=scope_current and all(dp[k] for k in ('complete_inbound','complete_outbound','complete_protected')) and not dp['unresolved'] and dp['scope_id']==d['scope']['dependency_scope_id'] and d['scope']['project_id'] in dp['projects'] and all(x['project_id'] in dp['projects'] for x in ex.values())
 if dp['scope_id']!=d['scope']['dependency_scope_id']:reason('SCOPE_MISMATCH',blocked=True,stage=0,refs=('/observations/dependencies/scope_id',))
 if not scope_complete:reason('DEPENDENCY_SCOPE_INCOMPLETE',stage=0,refs=('/observations/dependencies',))
 edges=sorted(dp['edges'],key=lambda e:(e['consumer'],e['target']))
 if duplicate([(e['consumer'],e['target']) for e in edges]):reason('DEPENDENCY_UNRESOLVED',blocked=True,stage=0,refs=('/observations/dependencies/edges',))
 nodes=ids|set(ex)
 graph={i:set() for i in nodes}
 for e in edges:
  c,t=e['consumer'],e['target']
  if c not in nodes or t not in nodes:reason('DEPENDENCY_UNRESOLVED',c+'->'+t,blocked=scope_complete,stage=0,refs=('/observations/dependencies/edges',))
  if c in graph:graph[c].add(t)
 def reach(i):
  R={i}; frontier=[i]
  while frontier:
   a=frontier.pop()
   for b in graph.get(a,()):
    if b not in R:R.add(b);frontier.append(b)
  return R
 for i in sorted(nodes):
  if any(i in reach(k) for k in graph[i]):reason('DEPENDENCY_CYCLE',i,True,0,('/observations/dependencies/edges',))
 for i,g in groups.items():
  if duplicate(g['depends_on']):reason('DECLARATION_CONFLICT',i,True,1)
  if set(g['depends_on'])!=graph[i]:reason('DEPENDENCY_UNRESOLVED',i,scope_complete,0,('/declaration/groups','/observations/dependencies/edges'))
 resolved={}
 def treatment_change(old,new,group_override,adjudication,role):
  if old==new:return True
  if old=='DISPOSABLE' and new in ('REVIEW','RETAIN'):return True
  if group_override and old=='REVIEW' and new in ('RETAIN','DISPOSABLE') and adjudication:return ROLES[role][0]!='RETAIN' or new=='RETAIN'
  if group_override and old=='RETAIN' and new=='DISPOSABLE' and adjudication:return ROLES[role][0]=='DISPOSABLE'
  return False
 for i,g in groups.items():
  role=g['role'];t,req0=ROLES[role];req=set(req0)|{'IDENTITY'}; adj=None
  for level in ('TEMPLATE','PROJECT'):
   row=defaults.get((level,role))
   if row:
    req.update(row['checks']);new=row.get('treatment',t)
    if not treatment_change(t,new,False,None,role):reason('DECLARATION_CONFLICT',i,True,1,('/declaration/defaults',))
    else:t=new
  ov=g['override']
  if ov:
   if duplicate(ov['checks']):reason('DECLARATION_CONFLICT',i,True,1)
   req.update(ov['checks']);adj=ov['adjudication'];new=ov.get('treatment',t)
   if not treatment_change(t,new,True,adj,role):reason('DECLARATION_CONFLICT',i,True,1)
   else:t=new
   if adj is not None:req.add('EXCEPTION')
  if t=='REVIEW' or role in ('ACCEPTED_PRODUCT','UNEXPECTED') and (not ov or ov.get('treatment') not in ('RETAIN','DISPOSABLE') or adj is None):
   reason('CLASSIFICATION_REVIEW',i,True,g['stage'])
  if t=='RETAIN':req.add('CUSTODY')
  if g['recovery_policy']!='NONE':req.add('RECOVERY')
  if role in ('INSTALLATION','CACHE') and g['recovery_policy']=='NONE':reason('DECLARATION_CONFLICT',i,True,1)
  if role=='DEPENDENCY_ASSET' and 'LEGAL' in req: req.add('LEGAL')
  g2={k:g[k] for k in ('id','role','root','stage','membership','recovery_policy','depends_on')}
  g2['membership']=dict(g2['membership'],members=sorted(g2['membership']['members'],key=lambda x:x['path']));g2['depends_on']=sorted(g['depends_on'])
  g2.update(treatment=t,required_checks=sorted(req),adjudication=adj);resolved[i]=g2
 continuing=set()
 for i in sorted(nodes):
  if i in ex or resolved[i]['treatment']=='RETAIN':
   continuing.update(reach(i)-{i})
 for i in ids&continuing:
  resolved[i]['required_checks']=sorted(set(resolved[i]['required_checks'])|{'CUSTODY'})
 # Independently supplied inventory, type and case aliases on both native profiles.
 inv=o['inventory']; current=fresh(inv,'$build',1)
 complete=current and inv['complete'] and inv['hidden_included'] and inv['links_not_followed'] and inv['entry_count']==len(inv['entries']) and not inv['errors']
 if not complete:reason('INVENTORY_INCOMPLETE',stage=1,refs=('/observations/inventory',))
 bypath={}; aliases={}; unsafe=False
 def check_paths(rows,sub,stage,expected=False):
  good=True;seen=set();aliases={}
  for x in rows:
   p=x['path']
   if not safe(p) or p in seen:
    reason('PATH_UNSAFE',sub,True,stage,('/observations/inventory',));good=False
   seen.add(p)
   parts=p.split('/')
   for j in range(1,len(parts)+1):
    a='/'.join(parts[:j]); low=a.lower()
    if low in aliases and aliases[low]!=a:reason('PATH_UNSAFE',sub,True,stage);good=False
    aliases[low]=a
   if x['kind'] in ('LINK','OTHER'):reason('LINK_OR_SPECIAL',p,True,stage);good=False
   elif not expected and ((x['kind']=='FILE' and (x['bytes'] is None or x['sha256'] is None)) or (x['kind']=='DIR' and (x['bytes'] is not None or x['sha256'] is not None))):
    reason('INVENTORY_INCOMPLETE',sub,stage=stage);good=False
   elif expected and x['kind']=='DIR' and ('bytes' in x or 'sha256' in x):reason('DECLARATION_CONFLICT',sub,True,stage);good=False
  kinds={x['path']:x['kind'] for x in rows}
  for p in kinds:
   parts=p.split('/')
   for j in range(1,len(parts)):
    q='/'.join(parts[:j])
    if q in kinds and kinds[q]!='DIR':reason('PATH_UNSAFE',p,True,stage);good=False
    elif not expected and q not in kinds:reason('INVENTORY_INCOMPLETE',p,stage=stage);good=False
  return good
 if not check_paths(inv['entries'],'$build',1):complete=False
 if not check_paths([dict(path=a,kind='DIR') for a in roots],'$build',1,True):complete=False
 bypath={x['path']:x for x in inv['entries']}
 claimed=set(); invsha={}; local={}; group_ok={}; manifest_proj={}
 manifests=o['manifests']; mb={m['group_id']:m for m in manifests}
 if duplicate([m['group_id'] for m in manifests]) or duplicate([m['slot'] for m in manifests]):reason('MANIFEST_MISMATCH',blocked=True,stage=1,refs=('/observations/manifests',))
 for m in manifests:
  if m['group_id'] not in ids or groups[m['group_id']]['membership']['mode']!='MANIFEST':reason('MANIFEST_MISMATCH',m['group_id'],True,1)
 slotids=[]
 for i,g in sorted(groups.items()):
  stage=g['stage'];root=g['root']; mem=g['membership']; ok=complete
  if not safe(root,True):reason('PATH_UNSAFE',i,True,1);ok=False
  if root!='.' and root in bypath and bypath[root]['kind']!='DIR':reason('PATH_UNSAFE',i,True,stage);ok=False
  expected={x['path']:x for x in mem['members']}
  if mem['min']>mem['max'] or (mem['mode']=='EXACT' and (mem['min']!=mem['max'] or mem['min']!=len(expected) or mem['manifest_slot'] is not None)) or (mem['mode']=='MANIFEST' and (root=='.' or mem['members'] or mem['manifest_slot'] is None)):
   reason('DECLARATION_CONFLICT',i,True,1);ok=False
  if not check_paths(mem['members'],i,stage,True):ok=False
  if mem['mode']=='MANIFEST':slotids.append(mem['manifest_slot'])
  actual={}
  for p,x in bypath.items():
   if root=='.':
    if p not in expected:continue
    if any(p==a or p.startswith(a+'/') for a in roots):reason('DECLARATION_CONFLICT',p,True,1);ok=False;continue
    rel=p
   elif p.startswith(root+'/'):rel=p[len(root)+1:]
   else:continue
   if p in claimed:reason('DECLARATION_CONFLICT',p,True,1);ok=False
   claimed.add(p);actual[rel]=dict(x,path=rel)
  selected=sorted(actual.values(),key=lambda x:x['path'])
  invsha[i]=H(selected) if complete else None
  M=None
  if mem['mode']=='MANIFEST':
   m=mb.get(i)
   if m is None:
    reason('CHECKPOINT_INCOMPLETE' if i not in due and o['execution'] in ('IN_PROGRESS','INTERRUPTED') else 'MANIFEST_MISSING',i,stage=stage,refs=('/observations/manifests',));ok=False;expected={}
   else:
    good=check_paths(m['entries'],i,stage);m_members=sorted(m['entries'],key=lambda x:x['path'])
    M={k:m[k] for k in ('group_id','slot','producer_stage','complete','evidence')};M['membership_sha256']=H(m_members);manifest_proj[i]=M
    if m['slot']!=mem['manifest_slot'] or m['producer_stage']!=stage:reason('MANIFEST_MISMATCH',i,True,stage);ok=False
    if not m['complete'] or not good:reason('MANIFEST_MISSING',i,stage=stage);ok=False
    if complete and m['complete'] and good and m_members!=selected:reason('MANIFEST_MISMATCH',i,True,stage,('/observations/manifests','/observations/inventory'));ok=False
    expected={x['path']:x for x in m_members}
  miss=sorted(set(expected)-set(actual)); extra=sorted(set(actual)-set(expected))
  if complete:
   if mem['mode']=='EXACT' or (i in mb and mb[i]['complete']):
    if miss:missing('REQUIRED_MEMBER_MISSING',i,stage);ok=False
    if extra:reason('UNEXPECTED_MEMBER',i,True,stage);ok=False
    for p in expected.keys()&actual.keys():
     if any(k in expected[p] and expected[p][k]!=actual[p][k] for k in ('kind','bytes','sha256')):
      reason('MEMBER_MISMATCH',i,True,stage);ok=False
   if not mem['min']<=len(actual)<=mem['max']:missing('CARDINALITY_MISMATCH',i,stage);ok=False
  local[i]=H(dict(basis_version=V,scope_sha256=scope,group=resolved[i],inventory_sha256=invsha[i],manifest=M)) if complete and (mem['mode']=='EXACT' or M is not None) else None
  group_ok[i]=ok
  r['groups'].append(dict(id=i,treatment=resolved[i]['treatment'],inventory_sha256=invsha[i],local_basis_sha256=local[i],basis_sha256=None,changed=True,required_checks=resolved[i]['required_checks'],valid_checks=['IDENTITY'] if ok else [],missing=miss if complete else [],unexpected=extra if complete else []))
 if duplicate(slotids):reason('DECLARATION_CONFLICT',blocked=True,stage=1)
 if complete:
  for p,x in sorted(bypath.items()):
   if p in claimed:continue
   if x['kind']=='DIR' and (p in roots or any(q.startswith(p+'/') for q in roots)):continue
   reason('UNEXPECTED_MEMBER',p,True,1,('/observations/inventory/entries',))
 # Dependency identity, survival and protection facts: state and durability distinct.
 external_current={i:fresh(x,i,0) for i,x in ex.items()}
 def external_ok(i,required=True):
  if i not in ex:reason('DEPENDENCY_UNRESOLVED',i,scope_complete,0);return False
  x=ex[i]
  if not external_current[i]:return False
  if x['state']=='MISSING':reason('DEPENDENCY_UNRESOLVED',i,True,0);return False
  if x['state']!='VERIFIED' or x['identity'] is None or not x['location']:reason('DEPENDENCY_UNRESOLVED',i,stage=0);return False
  if required:
   if x['inside_cleanroom'] is True:reason('DEPENDENCY_EXCLUSIVE',i,True,0);return False
   if x['durable'] is False:reason('CUSTODY_FAILED',i,True,0);return False
   if x['durable'] is not True or x['inside_cleanroom'] is not False:reason('DEPENDENCY_UNRESOLVED',i,stage=0);return False
  return True
 for i in sorted(ex):external_ok(i,i in continuing)
 for e in edges:
  t=e['target'];target=invsha.get(t) if t in ids else ex.get(t,{}).get('identity')
  if target is None or e['target_identity'] is None:reason('DEPENDENCY_UNRESOLVED',e['consumer']+'->'+t,stage=0)
  elif target!=e['target_identity'] and (t in ids or external_current.get(t)):reason('DEPENDENCY_UNRESOLVED',e['consumer']+'->'+t,True,0)
 for i in d['protected_ids']:
  if i in ids:reason('PROTECTED_OBJECT',i,True,0)
  elif i in ex:
   if external_current[i] and ex[i]['inside_cleanroom'] is True:reason('PROTECTED_OBJECT',i,True,0)
   else:external_ok(i)
  else:reason('DEPENDENCY_SCOPE_INCOMPLETE',i,stage=0)
 D={k:dp[k] for k in ('scope_id','complete_inbound','complete_outbound','complete_protected')}
 D.update(projects=sorted(dp['projects']),external=sorted([{k:v for k,v in a.items() if k not in ('observed_at','valid_until','evidence')} for a in dp['external']],key=lambda x:x['id']),edges=edges,unresolved=sorted(dp['unresolved']),protected_ids=sorted(d['protected_ids']))
 bs={}
 for i in sorted(ids):
  R=reach(i); E=[a for a in edges if a['consumer'] in R or a['target'] in R]; ends={k for a in E for k in (a['consumer'],a['target'])}
  facts=[dict(id=x,local_basis_sha256=local[x]) for x in sorted(R&ids)]
  bs[i]=H(dict(basis_version=V,scope_sha256=scope,local=facts,edges=E,external=[a for a in D['external'] if a['id'] in R|ends],scope={k:D[k] for k in ('scope_id','projects','complete_inbound','complete_outbound','complete_protected','unresolved','protected_ids')})) if all(a['local_basis_sha256'] is not None for a in facts) else None
 for g in r['groups']:g['basis_sha256']=bs[g['id']]
 build=H(dict(basis_version=V,scope_sha256=scope,declaration_sha256=decl,groups=[dict(id=i,basis_sha256=bs[i]) for i in sorted(ids)],dependencies=D,execution=o['execution'],successor=o['successor']))
 # Verified prior and successor amendment authorization; proof is adapter attestation of opaque records.
 prior=o['prior']; suc=o['successor']; prior_ok=False; successor_ok=False; old={}
 if prior:
  old={a['id']:a for a in prior['groups']}
  prior_ok=prior['verified'] and prior['scope_sha256']==scope and not duplicate([a['id'] for a in prior['groups']])
  if not prior_ok:reason('EVIDENCE_MISSING',stage=0)
  if prior['scope_sha256']!=scope:reason('SCOPE_MISMATCH',blocked=True,stage=0)
 if prior_ok:
  changed={i for i in ids|set(old) if i not in ids or i not in old or local[i] is None or local[i]!=old[i]['local_basis_sha256']}
  invalid=changed|{i for i in ids&set(old) if bs[i] is None or bs[i]!=old[i]['basis_sha256']}
 else:changed=set(ids);invalid=set(ids)
 r['changed_groups']=sorted(changed);r['invalidated_groups']=sorted(invalid)
 for g in r['groups']:g['changed']=g['id'] in changed
 if d['revision']==1:
  if suc is not None or prior_ok and (prior['declaration_revision']!=1 or prior['declaration_sha256']!=decl or set(old)!=ids):
   reason('DECLARATION_CONFLICT',blocked=True,stage=0);prior_ok=False
 else:
  if not prior_ok or not suc or not suc['verified']:reason('EVIDENCE_MISSING',stage=0,refs=('/observations/successor','/observations/prior'))
  else:
   before=len(earliest)
   removed=set(old)-ids
   if prior['declaration_revision']!=d['revision']-1 or prior['declaration_sha256']==decl or suc['prior_declaration_sha256']!=prior['declaration_sha256'] or suc['successor_declaration_sha256']!=decl or suc['scope_sha256']!=scope:
    reason('DECLARATION_CONFLICT',blocked=True,stage=0)
   if set(suc['affected_group_ids'])!=invalid or duplicate(suc['affected_group_ids']) or set(suc['removed_group_ids'])!=removed or duplicate(suc['removed_group_ids']):reason('DECLARATION_CONFLICT',blocked=True,stage=0)
   z=suc['removed_resolutions'];zs={a['group_id']:a for a in z}
   if set(zs)!=removed or len(zs)!=len(z):reason('EXCEPTION_UNRESOLVED',stage=0)
   for i,a in zs.items():
    if i not in old or a['prior_basis_sha256']!=old[i]['basis_sha256']:reason('DECLARATION_CONFLICT',i,True,0);continue
    if a['status']!='VERIFIED_RESOLVED' or a['evidence'] is None:reason('EXCEPTION_UNRESOLVED',i,a['status']=='UNRESOLVED',0)
    if duplicate(a['surviving_external_ids']):reason('DECLARATION_CONFLICT',i,True,0)
    for k in a['surviving_external_ids']:external_ok(k)
   if [a['stage'] for a in suc['eligible_prior_receipts']]!=list(range(len(suc['eligible_prior_receipts']))):reason('CHECKPOINT_CONFLICT',blocked=True,stage=0)
   for a in suc['eligible_prior_receipts']:
    cp=cp_by.get(a['stage']);
    if cp is None or a['receipt']!=cp['receipt'] or cp['declaration_sha256']!=prior['declaration_sha256']:reason('CHECKPOINT_CONFLICT',blocked=True,stage=a['stage'])
   successor_ok=len(earliest)==before
 # Check evidence freshness and current exact basis; stale evidence not promoted to current failure.
 checkrows=o['checks']; che={}; duplicate_checks=set()
 for a in checkrows:
  k=(a['subject'],a['kind'])
  if k in che:duplicate_checks.add(k);reason('EVIDENCE_CONFLICT',a['subject'],True,groups.get(a['subject'],{}).get('stage',6))
  che[k]=a
 def check(i,k,basis,stage):
  a=che.get((i,k));bad='CONTINUITY_UNVERIFIED' if k=='CONTINUITY' else 'CUSTODY_UNVERIFIED' if k=='CUSTODY' else 'RECOVERY_UNVERIFIED' if k=='RECOVERY' else 'EVIDENCE_MISSING'
  if a is None:
   reason('CHECKPOINT_INCOMPLETE' if o['execution'] in ('IN_PROGRESS','INTERRUPTED') and (i=='$build' or i not in due) else bad,i,stage=stage);return False
  if (i,k) in duplicate_checks:return False
  if basis is None or a['basis_sha256']!=basis or not fresh(a,i,stage):reason('EVIDENCE_STALE',i,stage=stage);return False
  if a['status']=='FAIL':reason({'CUSTODY':'CUSTODY_FAILED','RECOVERY':'RECOVERY_FAILED','DELIVERY':'DELIVERY_FAILED'}.get(k,'VERIFICATION_FAILED'),i,True,stage);return False
  if a['status']!='PASS':reason(bad,i,stage=stage);return False
  if k=='EXCEPTION' and i in resolved and resolved[i]['adjudication']!=a['evidence']:reason('EXCEPTION_UNRESOLVED',i,True,stage);return False
  if k=='CUSTODY':
   q=a['custody']
   if q is None:reason(bad,i,stage=stage);return False
   if q['outside_cleanroom'] is False or q['durable'] is False or q['readback_group_sha256'] is not None and q['readback_group_sha256']!=invsha.get(i):
    reason('CUSTODY_FAILED',i,True,stage);return False
   if q['outside_cleanroom'] is not True or q['durable'] is not True or q['readback_group_sha256'] is None:reason(bad,i,stage=stage);return False
  if k=='RECOVERY':
   q=a['recovery']; pol=groups.get(i,{}).get('recovery_policy','NONE')
   if q is None:reason(bad,i,stage=stage);return False
   required=['fresh_isolated','original_unavailable','declared_inputs_only']+(['offline_proven'] if q['offline_required'] or pol.endswith('_OFFLINE') else [])
   criterion='ACCEPTED_SEMANTIC' if pol.startswith('SEMANTIC') else 'EXACT'
   if q['outcome']=='FAIL' or any(q[k] is False for k in required) or q['criterion']!=criterion or pol.endswith('_OFFLINE') and not q['offline_required']:reason('RECOVERY_FAILED',i,True,stage);return False
   if q['outcome']!='PASS' or not all(q[k] is True for k in required):reason(bad,i,stage=stage);return False
  if k=='DELIVERY':
   q=a['delivery']
   if q is None:reason(bad,i,stage=stage);return False
   if not q['all_required_payloads_matched'] or q['exact_wrapper_required'] and q['wrapper_identity_match'] is False:reason('DELIVERY_FAILED',i,True,stage);return False
   if duplicate(q['destinations']):reason('EVIDENCE_CONFLICT',i,True,stage);return False
   if not q['destinations'] or q['exact_wrapper_required'] and q['wrapper_identity_match'] is None:reason(bad,i,stage=stage);return False
   if not all(external_ok(x) for x in q['destinations']):return False
  return True
 for a in checkrows:
  i,k=a['subject'],a['kind']
  if i!='$build' and i not in ids:reason('EVIDENCE_CONFLICT',i,True,1)
  for tag in ('custody','recovery','delivery'):
   if a[tag] is not None and k.lower()!=tag:reason('EVIDENCE_CONFLICT',i,True,groups.get(i,{}).get('stage',6))
  # All supplied evidence must be applicable; extra stale rows cannot silently attest readiness.
  if i=='$build' or i in ids:
   b=build if i=='$build' else bs[i]
   if a['basis_sha256']!=b or not fresh(a,i,groups.get(i,{}).get('stage',6)):reason('EVIDENCE_STALE',i,stage=groups.get(i,{}).get('stage',6))
   elif a['status']=='FAIL':
    reason({'CUSTODY':'CUSTODY_FAILED','RECOVERY':'RECOVERY_FAILED','DELIVERY':'DELIVERY_FAILED'}.get(k,'VERIFICATION_FAILED'),i,True,groups.get(i,{}).get('stage',6))
 for g in r['groups']:
  i=g['id'];stage=groups[i]['stage']
  for k in g['required_checks']:
   if k!='IDENTITY' and check(i,k,bs[i],stage):g['valid_checks'].append(k)
  g['valid_checks'].sort()
  if not group_ok[i]:earliest.append(stage)
 for k in sorted(set(d['build_checks'])|{'CONTINUITY'}):
  if k!='IDENTITY':check('$build',k,build,6)
 # Stage chain: no self-reference, one readback per exact receipt and binding.
 prefix=True;prev=None;valid_stages=[];eligible={x['stage']:x['receipt'] for x in (suc['eligible_prior_receipts'] if suc and successor_ok else [])}
 old_prefix_possible=True
 if [x['stage'] for x in checkpoints]!=sorted(x['stage'] for x in checkpoints):reason('CHECKPOINT_CONFLICT',blocked=True,stage=0)
 if duplicate([x['receipt']['sha256'] for x in checkpoints]):reason('CHECKPOINT_CONFLICT',blocked=True,stage=0)
 for s in range(7):
  cp=cp_by.get(s)
  if cp is None:reason('CHECKPOINT_INCOMPLETE',stage=s);prefix=False;continue
  good=True
  if cp['scope_sha256']!=scope or cp['previous_receipt_sha256']!=prev:reason('CHECKPOINT_CONFLICT',blocked=True,stage=s);good=False
  prev=cp['receipt']['sha256']
  if not cp['receipt_verified']:reason('CHECKPOINT_INCOMPLETE',stage=s);good=False
  expect={i:bs[i] for i in ids if groups[i]['stage']<=s}; bind={b['group_id']:b['basis_sha256'] for b in cp['bindings']}
  if len(bind)!=len(cp['bindings']):reason('CHECKPOINT_CONFLICT',blocked=True,stage=s);good=False
  if expect!=bind or any(b is None for b in expect.values()):reason('EVIDENCE_STALE',stage=s,refs=('/observations/checkpoints',));good=False
  manifest_expected=sorted([m for i,m in manifest_proj.items() if groups[i]['stage']==s],key=lambda m:m['group_id'])
  if sorted(cp['manifest_bindings'],key=lambda m:m['group_id'])!=manifest_expected:reason('EVIDENCE_STALE',stage=s,refs=('/observations/checkpoints','/observations/manifests'));good=False
  if cp['declaration_sha256']!=decl:
   if not (successor_ok and old_prefix_possible and eligible.get(s)==cp['receipt'] and prior and cp['declaration_sha256']==prior['declaration_sha256'] and not (set(expect)&invalid)):
    reason('EVIDENCE_MISSING' if d['revision']>1 and not successor_ok else 'EVIDENCE_STALE',stage=s);good=False
  else:old_prefix_possible=False
  if cp['effect']=='UNCERTAIN':reason('EFFECT_UNCERTAIN',stage=s);good=False
  if cp['status']!='COMPLETED':
   if cp['status']=='SKIPPED_AUTHORIZED' and o['execution']=='ABANDONED' and cp['adjudication'] is not None and cp['effect']=='NONE':pass
   elif cp['status'] in ('BLOCKED','FAILED_CONTAINED'):reason('VERIFICATION_FAILED',blocked=True,stage=s);good=False
   else:reason('CHECKPOINT_INCOMPLETE',stage=s);good=False
  prefix=prefix and good
  if prefix:valid_stages.append(s)
 if o['execution'] not in ('COMPLETED','ABANDONED'):reason('EXECUTION_OPEN',stage=min(set(range(7))-set(valid_stages),default=6))
 for g in r['groups']:
  if g['required_checks']!=g['valid_checks']:earliest.append(groups[g['id']]['stage'])
 if not reasons and any(g['required_checks']!=g['valid_checks'] for g in r['groups']):reason('EVIDENCE_MISSING')
 r['reasons']=sorted(reasons,key=lambda a:(a['code'],a['severity'],a['subject'],a['refs']))
 if reasons:r['disposition']='BLOCKED' if any(a['severity']=='BLOCKED' for a in reasons) else 'INDETERMINATE'
 else:r['disposition']='READY_FOR_DISPOSAL'
 r['earliest_incomplete_stage']=min(earliest) if earliest else None
 if r['disposition']=='READY_FOR_DISPOSAL':r['resume']='NONE'
 elif any(c['effect']=='UNCERTAIN' for c in checkpoints):r['resume']='HOLD_RECONCILE_EFFECT'
 elif o['execution'] in ('IN_PROGRESS','INTERRUPTED') and valid_stages==list(range(len(valid_stages))) and all(a['code'] in ('EXECUTION_OPEN','CHECKPOINT_INCOMPLETE') for a in reasons):r['resume']='RESUME_FIRST_INCOMPLETE'
 return r

def validate_times(x):
 if isinstance(x,dict):
  for k,v in x.items():
   if k in ('as_of','observed_at','valid_until') and v is not None:stamp(v)
   else:validate_times(v)
 elif isinstance(x,list):
  for v in x:validate_times(v)
def main():
 p=argparse.ArgumentParser();p.add_argument('--declaration',required=True);p.add_argument('--observations',required=True)
 a=p.parse_args()
 try:
  d,o=read(a.declaration),read(a.observations)
  if not shape_declaration(d) or not shape_observations(o):raise ValueError('wire shape')
  validate_times(o)
 except (ValueError,UnicodeError,OSError,TypeError,RecursionError):
  r=result();r['reasons']=[dict(code='INPUT_INVALID',severity='INDETERMINATE',subject='$build',refs=['/declaration','/observations'])];sys.stdout.buffer.write(canonical(r)+b'\n');return 2
 try:r=calculate(d,o)
 except Exception as e:
  print(type(e).__name__+': '+str(e),file=sys.stderr);return 1
 sys.stdout.buffer.write(canonical(r)+b'\n');return 0
if __name__=='__main__':raise SystemExit(main())
