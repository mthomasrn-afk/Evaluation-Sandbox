# SPDX-License-Identifier: MIT
"""Resolve only pinned official schema references; no network during validation."""
import json,sys,pathlib,hashlib
def validate(path,root):
    root=pathlib.Path(root)
    sys.path.insert(0,str(root/'fastjsonschema-2.21.2-py3-none-any.whl'))
    import fastjsonschema
    bom=json.loads((root/'bom-1.3.schema.json').read_text(encoding='utf-8'))
    spdx=json.loads((root/'spdx.schema.json').read_text(encoding='utf-8'))
    def ref(uri):
        if uri not in ('http://cyclonedx.org/schema/spdx.schema.json','https://cyclonedx.org/schema/spdx.schema.json'):
            raise ValueError('UNPINNED_SCHEMA_REFERENCE')
        return spdx
    check=fastjsonschema.compile(bom,handlers={'https':ref,'http':ref},use_default=False)
    d=json.loads(pathlib.Path(path).read_text(encoding='utf-8'))
    check(d)
    if d.get('specVersion')!='1.3' or not isinstance(d.get('metadata'),dict):raise ValueError('VERSION_OR_METADATA')
    components=d.get('components',[])
    ids=[x['bom-ref'] for x in components if 'bom-ref' in x]
    if len(ids)!=len(set(ids)):raise ValueError('DUPLICATE_COMPONENT_REFS')
    mid=d['metadata'].get('component',{}).get('bom-ref')
    allowed=set(ids)|({mid} if mid else set())
    edges=d.get('dependencies',[])
    if any(e.get('ref') not in allowed or any(t not in allowed for t in e.get('dependsOn',[])) for e in edges):raise ValueError('DANGLING_DEPENDENCY_REF')
    negative_pass=False
    bad=dict(d);bad['bomFormat']='invalid'
    try:check(bad)
    except fastjsonschema.JsonSchemaException:negative_pass=True
    if not negative_pass:raise ValueError('NEGATIVE_ORACLE_FAILURE')
    return {'schema_valid':True,'negative_oracle_pass':True,'components':len(components),'identified_refs':len(ids),'dependency_rows':len(edges),'spec_version':'1.3','metadata_present':True}
if __name__=='__main__':
    try:
        result=validate(sys.argv[1],sys.argv[2]);print('CDX_VALIDATOR='+json.dumps(result,sort_keys=True));sys.exit(0)
    except Exception as e:
        # No raw potentially sensitive report values.
        print('CDX_VALIDATOR='+json.dumps({'schema_valid':False,'error_class':type(e).__name__,'rule':getattr(e,'rule',None),'path':getattr(e,'path',None)}));sys.exit(1)
