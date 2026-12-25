# SPDX-License-Identifier: MIT
import json,sys,re
try:
    from spdx_tools.spdx.parser.parse_anything import parse_file
    from spdx_tools.spdx.validation.document_validator import validate_full_spdx_document
    d=parse_file(sys.argv[1]); errs=validate_full_spdx_document(d)
    # Expose counts and bounded error categories, not upstream text or raw report.
    categories={}
    patterns={'version':r'version','checksum':r'checksum|sha1','license':r'license','identifier':r'spdx.?id|identifier','namespace':r'namespace','creation':r'creation|created','relationship':r'relationship','package':r'package','file':r'file'}
    for e in errs:
        s=str(e).lower()
        matched=[k for k,v in patterns.items() if re.search(v,s)] or ['other']
        for k in matched:categories[k]=categories.get(k,0)+1
    diagnostics=[]
    for e in errs:
        c=e.context;el=c.full_element
        diagnostics.append({'message':e.validation_message,'spdx_id':c.spdx_id,'parent_id':c.parent_id,
                            'element_type':str(c.element_type),'element':{k:str(getattr(el,k)) for k in ('spdx_element_id','related_spdx_element_id','relationship_type','spdx_id','name','version') if hasattr(el,k)}})
    print('SPDX_VALIDATOR='+json.dumps({'parsed':True,'error_count':len(errs),'categories':categories,'errors':diagnostics},sort_keys=True))
    sys.exit(1 if errs else 0)
except Exception as e:
    print('SPDX_VALIDATOR='+json.dumps({'parsed':False,'exception_class':type(e).__name__,'reason_category':'unsupported_version' if 'version' in str(e).lower() else 'parse_or_validation_error'}))
    sys.exit(2)
