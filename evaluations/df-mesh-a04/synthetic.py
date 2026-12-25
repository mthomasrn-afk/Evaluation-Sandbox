# SPDX-License-Identifier: MIT
"""Independent generic primitive; no project or consumer engineering."""
import io,json,hashlib,importlib,importlib.metadata as md,importlib.machinery,pathlib
import numpy as np, scipy, scipy.linalg, scipy.sparse, trimesh, fcl, Cython
def check(ok,label):
    if not bool(ok):raise RuntimeError('CHECK_FAILED_'+label)
def canon(m):
    vs=[tuple(float(x) for x in p) for p in m.vertices]
    return {'vertices':sorted(vs),'triangles':sorted(tuple(sorted(vs[i] for i in face)) for face in m.faces)}
def topology(m):
    return {'vertices':len(m.vertices),'faces':len(m.faces),'unique_edges':len(m.edges_unique),'watertight':bool(m.is_watertight),'euler':int(m.euler_number),'bounds':np.asarray(m.bounds).tolist()}
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    fixture={'vertices':[[0,0,0],[2,0,0],[0,3,0],[0,0,4]],'faces':[[0,2,1],[0,1,3],[1,2,3],[2,0,3]]}
    expected={'vertices':4,'faces':4,'unique_edges':6,'watertight':True,'euler':2,'bounds':[[0.,0.,0.],[2.,3.,4.]]}
    mesh=trimesh.Trimesh(vertices=fixture['vertices'],faces=fixture['faces'],process=False)
    oracle={'vertices':sorted(tuple(map(float,v)) for v in fixture['vertices']),'triangles':sorted(tuple(sorted(tuple(map(float,fixture['vertices'][i])) for i in face)) for face in fixture['faces'])}
    out={'fixture':fixture,'expected':expected,'cases':{},'versions':{k:md.version(k) for k in ['trimesh','numpy','scipy','python-fcl','Cython']}}
    check(canon(mesh)==oracle,'creation_enumeration');check(topology(mesh)==expected,'creation_topology')
    out['cases']['creation_enumeration_topology']={'pass':True,'observed':topology(mesh)}
    obj=b'v 0 0 0\nv 2 0 0\nv 0 3 0\nv 0 0 4\nf 1 3 2\nf 1 2 4\nf 2 3 4\nf 3 1 4\n'
    m=trimesh.load_mesh(io.BytesIO(obj),file_type='obj',process=False)
    check(canon(m)==oracle and topology(m)==expected,'independent_ingestion')
    out['cases']['independent_obj_ingestion']={'pass':True,'observed':topology(m),'input_sha256':sha(obj)}
    for typ in ('obj','ply'):
        b=mesh.export(file_type=typ);b=b.encode() if isinstance(b,str) else b
        check(isinstance(b,bytes) and len(b)>0,'export_'+typ)
        rt=trimesh.load_mesh(io.BytesIO(b),file_type=typ,process=False)
        check(canon(rt)==oracle and topology(rt)==expected,'roundtrip_'+typ)
        out['cases']['roundtrip_'+typ]={'pass':True,'observed':topology(rt),'export_bytes':len(b),'export_sha256':sha(b)}
    a=np.array([[1,2],[3,4]],dtype=np.int64);v=np.array([5,6],dtype=np.int64);got=(a@v).tolist();check(got==[17,39],'numpy_matmul')
    out['cases']['numpy_exact_matmul']={'pass':True,'expected':[17,39],'observed':got}
    s=scipy.linalg.solve(np.array([[3.,1.],[1.,2.]]),np.array([9.,8.]));check(np.allclose(s,[2.,3.],rtol=0,atol=1e-12),'scipy_solve')
    mat=scipy.sparse.csr_matrix([[2,0,1],[0,3,0],[1,0,4]]);sv=(mat@np.array([1,2,3])).tolist();check(sv==[5,6,13],'scipy_sparse')
    out['cases']['scipy_numerical']={'pass':True,'expected_solution':[2.,3.],'observed_solution':[round(float(v),12) for v in s],'expected_sparse':[5,6,13],'observed_sparse':sv}
    native=importlib.import_module('fcl.fcl');check(any(str(native.__file__).endswith(suf) for suf in importlib.machinery.EXTENSION_SUFFIXES),'fcl_native')
    importlib.import_module('Cython.Compiler.Main')
    out['cases']['fcl_native_loading']={'pass':True,'module':native.__name__,'extension_loaded':True}
    out['cases']['cython_availability']={'pass':True,'compiler_module_import':True}
    try:trimesh.load_mesh(io.BytesIO(b'not a ply file\n'),file_type='ply',process=False)
    except Exception as exc:out['cases']['malformed_mesh']={'pass':True,'rejection':type(exc).__name__}
    else:raise RuntimeError('CHECK_FAILED_malformed_mesh')
    try: np.ones((2,3))@np.ones((2,2))
    except ValueError:out['cases']['malformed_numpy']={'pass':True,'rejection':'ValueError'}
    else:raise RuntimeError('CHECK_FAILED_malformed_numpy')
    try: scipy.linalg.solve(np.array([[1.,2.],[2.,4.]]),np.array([1.,2.]))
    except np.linalg.LinAlgError:out['cases']['singular_scipy']={'pass':True,'rejection':'LinAlgError'}
    else:raise RuntimeError('CHECK_FAILED_singular_scipy')
    check(not (pathlib.Path(trimesh.__file__).parent/'resources/schema/gltf2.schema.zip').exists(),'restricted_resource_absence')
    out['cases']['restricted_schema_resource_absent']={'pass':True,'no_schema_validation_claim':True}
    print(json.dumps(out,sort_keys=True,separators=(',',':')))
if __name__=='__main__':main()
