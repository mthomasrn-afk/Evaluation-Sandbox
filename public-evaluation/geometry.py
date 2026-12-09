#!/usr/bin/env python3
"""Independent Sculta CLI fixtures. Python 3.10+ standard library; no network.

Usage: python3 geometry.py SCULTA_BINARY OUTPUT_DIRECTORY [--fixtures-only]
All fixtures are independently authored and synthetic.
SPDX-License-Identifier: CC0-1.0
"""
import collections
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import struct
import subprocess
import sys
import time


# Freeze tolerances before running the candidate. Wavefront vertices are written
# to 1 µ model units, so propagate 0.5e-6 quantization into volume conservatively.
# For curved bools use the fixed analytic-to-inscribed interval; separate tests
# of primitive meshes require tight agreement with the known polygon volume.
OBJ_COORD_ATOL = 6e-7
OBJ_VOL_ATOL = 0.002
GLB_COORD_ATOL_METRES = 6e-9  # <3 float32 ULP at the largest SI endpoint here.
RECT = 'units("mm")\nrect = box(20,30,40) | move(3,5,7)\n'
CURVED = 'units("mm")\ncurved = box(40,30,8) | cut(cyl(4,16,segs=32))\n'
ASSEMBLY = ('units("mm")\n'
            'alpha = box(20,30,8) | move(5,7,11) | mat("ochre",color=(0.7,0.3,0.1))\n'
            'beta = box(6,10,12) | move(30,-5,2) | mat("slate",color=(0.2,0.4,0.8))\n')
CURVE_VOL_MM3 = 9600 - 128 * math.pi
CURVE_POLY_VOL_MM3 = 9600 - 2048 * math.sin(2 * math.pi / 32)
UNITS = (
    ('mm', 'units("mm")\n', '25.4,12.7,6.35', ()),
    ('inch', '', '1,0.5,0.25', ('--unit', 'in')),
    ('meter', 'units("m")\n', '0.0254,0.0127,0.00635', ()),
    ('default', '', '0.0254,0.0127,0.00635', ()),
)
NATIVE_EXPECTED = {
    'unit': 'mm',
    'rect': {'minimum': [-7,-10,-13], 'maximum': [13,20,27], 'volume': 24000, 'solids': 1},
    'curved': {'minimum': [-20,-15,-4], 'maximum': [20,15,4],
               'analytic_volume': CURVE_VOL_MM3, 'polygonal_volume': CURVE_POLY_VOL_MM3,
               'volume_limits': [CURVE_VOL_MM3 - 0.02, CURVE_POLY_VOL_MM3 + 0.02],
               'through_bore_radius': 4, 'solids': 1, 'segments': 32},
    'assembly': {
        'alpha': {'minimum': [-5,-8,7], 'maximum': [15,22,15], 'volume': 4800, 'material': 'ochre'},
        'beta': {'minimum': [27,-10,-4], 'maximum': [33,0,8], 'volume': 720, 'material': 'slate'},
    },
    'glb_axis_map': '[x,z,-y]',
    'glb_unit': 'metre',
    'obj_axis_map': '[x,y,z]',
    'obj_unit': 'unencoded; source mm',
    'unit_step_variants': {'minimum': [-12.7,-6.35,-3.175],
                           'maximum': [12.7,6.35,3.175], 'volume': 2048.383, 'solids': 1},
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def limits(points):
    if not points or not all(math.isfinite(c) for p in points for c in p):
        raise ValueError('empty or nonfinite coordinates')
    return [[min(p[k] for p in points) for k in range(3)],
            [max(p[k] for p in points) for k in range(3)]]


def sub(a, b):
    return tuple(a[i] - b[i] for i in range(3))


def cross(a, b):
    return tuple(a[(i+1)%3]*b[(i+2)%3] - a[(i+2)%3]*b[(i+1)%3] for i in range(3))


def dot(a, b):
    return math.fsum(a[i]*b[i] for i in range(3))


def obj_model(path):
    vertices, parts = [], collections.defaultdict(list)
    name = 'unnamed'
    for line in path.read_text(encoding='utf-8').splitlines():
        fields = line.strip().split()
        if not fields:
            continue
        if fields[0] == 'o':
            name = ' '.join(fields[1:])
        elif fields[0] == 'v':
            if len(fields) != 4:
                raise ValueError('expected three OBJ coordinates')
            vertices.append(tuple(map(float, fields[1:])))
        elif fields[0] == 'f':
            face = tuple(int(f.split('/')[0]) for f in fields[1:])
            if len(face) < 3 or any(i < 1 or i > len(vertices) for i in face):
                raise ValueError('invalid synthetic OBJ face indices')
            parts[name].append(tuple(i-1 for i in face))
    limits(vertices)
    if not parts:
        raise ValueError('no OBJ faces')
    return vertices, parts


def mesh_metrics(points, faces):
    ids = set(i for f in faces for i in f)
    used = [points[i] for i in sorted(ids)]
    mins, maxs = limits(used)
    # Translate reference origin before tetrahedron sum to avoid large-offset loss.
    origin = tuple((a+b)/2 for a,b in zip(mins,maxs))
    wedges = []
    edges, neighbors = collections.defaultdict(list), collections.defaultdict(set)
    degeneracy = 0
    for f in faces:
        if len(f) != len(set(f)):
            degeneracy += 1
        for a,b in zip(f, f[1:]+f[:1]):
            edges[tuple(sorted((a,b)))].append((a,b))
            neighbors[a].add(b)
            neighbors[b].add(a)
        base = sub(points[f[0]], origin)
        local_cross = []
        for i in range(1,len(f)-1):
            q, r = sub(points[f[i]], origin), sub(points[f[i+1]], origin)
            wedges.append(dot(base, cross(q,r))/6)
            local_cross.append(cross(sub(q, base), sub(r,base)))
        area_twice = [math.fsum(a[k] for a in local_cross) for k in range(3)]
        if dot(area_twice,area_twice) <= 4e-24:
            degeneracy += 1
    boundary = sum(len(x)==1 for x in edges.values())
    nonmanifold = sum(len(x)>2 for x in edges.values())
    wrong_winding = sum(len(x)==2 and x[0] != tuple(reversed(x[1])) for x in edges.values())
    components = 0
    visit = set(ids)
    while visit:
        components += 1
        stack = [visit.pop()]
        while stack:
            n = stack.pop()
            for nxt in neighbors[n] & visit:
                visit.remove(nxt)
                stack.append(nxt)
    return {'minimum': mins, 'maximum': maxs, 'volume_signed': math.fsum(wedges),
            'vertices': len(ids), 'faces':len(faces), 'edges':len(edges),
            'boundary_edges':boundary, 'nonmanifold_edges':nonmanifold,
            'wrong_winding_edges':wrong_winding, 'degenerate_face_events':degeneracy,
            'components':components, 'euler':len(ids)-len(edges)+len(faces)}


def normalization(points, faces):
    # Sort points and cyclic face loops, retaining winding and face connectivity;
    # ignore ordering and canonicalize signed zero, not geometric precision.
    def norm(p):
        return tuple(float(c) + 0.0 for c in p)
    loops = []
    for f in faces:
        xyz = [norm(points[i]) for i in f]
        loops.append(min(tuple(xyz[j:]+xyz[:j]) for j in range(len(xyz))))
    return sha(json.dumps([sorted(map(norm,points)), sorted(loops)],
                          separators=(',', ':'), allow_nan=False).encode())


def parse_glb(path):
    raw = path.read_bytes()
    if len(raw)<20 or struct.unpack('<4sII', raw[:12]) != (b'glTF',2,len(raw)):
        raise ValueError('invalid GLB header')
    pos = 12
    data = {}
    while pos < len(raw):
        count, kind = struct.unpack_from('<I4s', raw, pos)
        pos += 8
        if count%4 or pos+count>len(raw) or kind in data:
            raise ValueError('bad GLB chunk')
        data[kind] = raw[pos:pos+count]
        pos += count
    scene = json.loads(data[b'JSON'])
    buf = data[b'BIN\0']
    observed = {}
    # Sculta makes flat mesh-root scenes for these fixtures. Reject any unknown
    # transform/layout rather than measuring local coordinates as world coordinates.
    for ix in scene['scenes'][scene.get('scene', 0)]['nodes']:
        node = scene['nodes'][ix]
        if node.keys() & {'rotation','scale','matrix','children'}:
            raise ValueError('unexpected root transform; world-position oracle cannot apply')
        coords, mats = [], []
        for prim in scene['meshes'][node['mesh']]['primitives']:
            st = scene['accessors'][prim['attributes']['POSITION']]
            if st.get('componentType') != 5126 or st.get('type')!='VEC3' or 'sparse' in st:
                raise ValueError('unsupported POSITION accessor for synthetic GLB')
            view = scene['bufferViews'][st['bufferView']]
            if view.get('buffer') != 0:
                raise ValueError('synthetic GLB unexpectedly contains external buffer')
            base = view.get('byteOffset',0)
            start = base + st.get('byteOffset',0)
            stride = view.get('byteStride',12)
            count = st['count']
            if stride<12 or count<1 or start<base or start+(count-1)*stride+12>min(len(buf),base+view['byteLength']):
                raise ValueError('POSITION accessor outside buffer view')
            off = node.get('translation',[0,0,0])
            for k in range(count):
                vals = struct.unpack_from('<fff',buf,start+k*stride)
                coords.append(tuple(vals[j]+off[j] for j in range(3)))
            if 'material' in prim:
                mats.append(scene['materials'][prim['material']].get('name'))
        low,high = limits(coords)
        name = node.get('name')
        if name in observed:
            raise ValueError('duplicate GLB node name')
        observed[name]={'minimum': low, 'maximum': high, 'position_samples':len(coords),
                        'material_names': mats}
    return observed


def coord_match(obs, lo, hi, atol):
    return all(abs(x-y)<=atol for a,b in ((obs['minimum'],lo),(obs['maximum'],hi))
               for x,y in zip(a,b))


def obj_match(m, lo, hi, vlo, vhi, components, genus):
    return (coord_match(m,lo,hi,OBJ_COORD_ATOL)
            and vlo-OBJ_VOL_ATOL <= m['volume_signed'] <= vhi+OBJ_VOL_ATOL
            and m['components']==components
            and m['euler']==2*components-2*genus
            and all(m[k]==0 for k in ('boundary_edges','nonmanifold_edges',
                                     'wrong_winding_edges','degenerate_face_events')))


def glb_xyz_bounds(model_min, model_max, scale):
    return ([scale*model_min[0],scale*model_min[2],-scale*model_max[1]],
            [scale*model_max[0],scale*model_max[2],-scale*model_min[1]])


def main():
    if len(sys.argv) not in (3,4) or (len(sys.argv)==4 and sys.argv[3]!='--fixtures-only'):
        raise SystemExit(__doc__)
    fixtures_only=len(sys.argv)==4
    binary = Path(sys.argv[1]).resolve(strict=True)
    out = Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise SystemExit('a fresh output directory is required')
    (out/'native_expected.json').write_text(json.dumps(NATIVE_EXPECTED,indent=2)+'\n')
    rows, streams = [], []
    cli_env = {'PATH':os.defpath, 'HOME':str(out), 'TMPDIR':str(out),
               'LC_ALL':'C','TZ':'UTC'}

    def add(name,status,expected,observed):
        rows.append(dict(case=name,status=status,expected=expected,observed=observed))

    def run(args, name, code=None):
        t0=time.perf_counter()
        try:
            result=subprocess.run([str(binary),*args], input=code or '', cwd=out,env=cli_env,
                                  text=True,encoding='utf-8',errors='replace',capture_output=True,timeout=25)
            rc,std,err=result.returncode,result.stdout,result.stderr
        except subprocess.TimeoutExpired:
            rc,std,err=124,'','bounded timeout (25 seconds)'
        ms=(time.perf_counter()-t0)*1000
        redact=lambda s:s.replace(str(binary),'<sculta>').replace(str(out),'<scratch>')
        streams.append({'case':name, 'argv':args,'script_sha256':sha((code or '').encode()),
                        'exit':rc,'stdout':redact(std)[:1600],'stderr':redact(err)[:1000],
                        'elapsed_ms':round(ms,5)})
        return rc,ms

    def emit(name,code,suffix, flags=(), filename=None):
        path = out/(filename or name+'.'+suffix)
        (out/(name+'.sculta')).write_text(code,encoding='utf-8')
        args = ['eval','--strict','--no-fs','--out',path.name,*flags,'-']
        rc,ms=run(args,name,code)
        return path,rc,ms

    def obj(name, code, lo, hi, volume, components=1, genus=0, flags=(), filename=None):
        lo_vol,hi_vol = volume if isinstance(volume,tuple) else (volume,volume)
        exp = {'minimum':lo,'maximum':hi,'volume_interval_before_rounding':[lo_vol,hi_vol],
               'bbox_atol':OBJ_COORD_ATOL,'volume_atol':OBJ_VOL_ATOL,'components':components,'genus':genus}
        path,rc,ms=emit(name,code,'obj',flags,filename)
        got={'returncode':rc,'file_exists':path.is_file()}
        verdict=False
        if rc==0 and path.is_file():
            try:
                p,parts=obj_model(path)
                f=[f for group in parts.values() for f in group]
                m=mesh_metrics(p,f)
                got.update(m)
                got['normalized_geometry_sha256']=normalization(p,f)
                got['obj_sha256']=sha(path.read_bytes())
                verdict=obj_match(m,lo,hi,lo_vol,hi_vol,components,genus)
            except (ValueError,OSError,IndexError,KeyError,OverflowError) as e:
                got['parse_failure']=str(e)[:150]
        add(name,'PASS' if verdict else 'FAIL',exp,got)
        return got,ms

    def negative(name, code, flags=(), suffix='obj', allowed=(1,2,3)):
        p,rc,_=emit(name,code,suffix,flags)
        good=rc in allowed and not p.exists()
        add(name, 'PASS' if good else 'FAIL', {'exit_one_of':allowed,'successful_output':False},
            {'returncode':rc,'output_exists':p.exists(),'stderr':streams[-1]['stderr']})

    def publish(timings):
        # getrusage uses children peak high-water mark on Linux, not per-scenario memory.
        import resource
        summary=dict(binary_sha256=sha(binary.read_bytes()),binary_bytes=binary.stat().st_size,
                     memory={'children_peak_rss_kib':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
                             'scope':'maximum of completed children on Linux, not per-phase or aggregate'},
                     clock='perf_counter; wall time includes fresh process startup; OS cache not cleared',
                     timings=timings, fixture_only=fixtures_only, matrix=rows,cli_records=streams)
        (out/'geometry_results.json').write_text(json.dumps(summary,indent=2,allow_nan=False)+'\n',encoding='utf-8')
        for row in rows:
            print('SCULTA_CASE '+json.dumps(row,sort_keys=True,allow_nan=False),flush=True)
        for entry in streams:
            if entry['exit'] != 0:
                print('SCULTA_CLI_ADVERSE '+json.dumps(entry,sort_keys=True),flush=True)
        print('SCULTA_ACCOUNTING '+json.dumps({k:v for k,v in summary.items() if k not in ('matrix','cli_records')},sort_keys=True),flush=True)
        # Native evidence must still run if a geometry requirement fails. Its caller
        # should preserve this exit and continue unaffected branches.
        return 1 if any(row['status']=='FAIL' for row in rows) else 0

    def produce_native():
        steps=[('rect',RECT,()),('curved',CURVED,())]
        steps += [(f'unit-{name}',decl+f'part=box({sizes})\n',flags)
                  for name,decl,sizes,flags in UNITS]
        for name,code,flags in steps:
            p,rc,_=emit(name,code,'step',flags)
            raw=p.read_bytes() if p.is_file() else b''
            good=rc==0 and raw.startswith(b'ISO-10303-21;') and b'END-ISO-10303-21;' in raw
            add('step_emission_'+name, 'PASS' if good else 'FAIL',
                'STEP emission only; independent native B-rep acceptance separate',
                {'returncode':rc,'bytes':len(raw),'sha256':sha(raw) if raw else None,
                 'surface_entity_counts': {k:raw.count(k.encode()+b'(') for k in
                    ('PLANE','CYLINDRICAL_SURFACE','ADVANCED_FACE','MANIFOLD_SOLID_BREP','FACETED_BREP')}})
        for fmt in ('glb','obj'):
            p,rc,_=emit('assembly_'+fmt,ASSEMBLY,fmt,('--scene',),filename='assembly.'+fmt)
            exp,obs={}, {'returncode':rc}
            good=False
            if rc==0 and p.is_file():
                try:
                    if fmt=='obj':
                        pts,parts=obj_model(p)
                        readings={k:mesh_metrics(pts,f) for k,f in parts.items()}
                    else:
                        readings=parse_glb(p)
                    obs['parts']=readings
                    obs['sha256']=sha(p.read_bytes())
                    good=set(readings)==set(NATIVE_EXPECTED['assembly'])
                    for k,spec in NATIVE_EXPECTED['assembly'].items():
                        lo,hi=spec['minimum'],spec['maximum']
                        if fmt=='obj':
                            v=spec['volume']
                            exp[k]={'minimum':lo,'maximum':hi,'volume_mm3':v,'material':'not encoded'}
                            good=good and obj_match(readings[k],lo,hi,v,v,1,0)
                        else:
                            lo,hi=glb_xyz_bounds(lo,hi,.001)
                            exp[k]={'minimum':lo,'maximum':hi,'material':spec['material'],'unit':'m'}
                            good=good and coord_match(readings[k],lo,hi,GLB_COORD_ATOL_METRES)
                            good=good and set(readings[k]['material_names'])=={spec['material']}
                except (ValueError,IndexError,KeyError,struct.error) as e:
                    obs['parse_failure']=str(e)[:150]
            add('assembly_'+fmt,'PASS' if good else 'FAIL',exp or NATIVE_EXPECTED['assembly'],obs)

    rc,ms=run(['--version'],'candidate_version')
    version_ok=rc==0 and streams[-1]['stdout'].strip()=='sculta 0.4.6'
    add('candidate_version','PASS' if version_ok else 'FAIL','sculta 0.4.6',streams[-1]['stdout'].strip())
    if not version_ok:
        (out/'geometry_results.json').write_text(json.dumps({'matrix':rows,'cli_records':streams},indent=2)+'\n')
        print(json.dumps(rows[0],sort_keys=True))
        return 2

    if fixtures_only:
        produce_native()
        return publish({})

    # CSG oracle by independent interval inclusion/exclusion, in model units:
    # base 10*6*4, add 4*6*4 minus 1*6*4 overlap, cut 2*2*4,
    # intersect X [-5,7] removes rightmost 1*6*4.
    ortho=('part = box(10,6,4) | add(box(4,6,4), at=(6,0,0))'
           ' | cut(box(2,2,8)) | intersect(box(12,10,10,at=(1,0,0)))\n')
    got,_=obj('orthogonal_union_cut_intersection',ortho,[-5,-3,-2],[7,3,2],272,genus=1)
    second,_=obj('orthogonal_repeat',ortho,[-5,-3,-2],[7,3,2],272,genus=1)
    n1,n2=got.get('normalized_geometry_sha256'),second.get('normalized_geometry_sha256')
    add('normalized_reexecution', 'PASS' if n1 and n1==n2 else 'FAIL',
        'identical parsed coordinate/face topology after canonical ordering', [n1,n2])
    obj('disjoint_union','part=box(2,4,6) | add(box(2,4,6),at=(9,0,0))\n',
        [-1,-2,-3],[10,2,3],96,components=2)
    obj('disjoint_subtraction','part=box(2,4,6) | cut(box(2,4,6),at=(9,0,0))\n',
        [-1,-2,-3],[1,2,3],48)
    negative('disjoint_intersection_empty','part=box(2,4,6) | intersect(box(2,4,6,at=(9,0,0)))\n',
             allowed=(1,3))
    obj('offset_repeated_through_boxes',
        'part=box(30,12,4) | cut(box(2,2,8),at=[(-8,1,0),(0,-2,0),(7,1,0)])\n',
        [-15,-6,-2],[15,6,2],1392,genus=3)
    obj('l_prism_extruded',
        'part=extrude2d([(0,0),(5,0),(5,2),(2,2),(2,5),(0,5)],-1,3)\n',
        [0,0,-1],[5,5,3],64)
    obj('rotated_translated','part=box(2,4,6) | rot(0,0,90) | move(7,-2,4)\n',
        [5,-3,1],[9,-1,7],48)
    obj('decimal_precision','part=box(2.1234567,1.7654321,3.2468135) | move(0.1254321,-0.1256789,0.3333333)\n',
        [0.1254321-2.1234567/2,-0.1256789-1.7654321/2,0.3333333-3.2468135/2],
        [0.1254321+2.1234567/2,-0.1256789+1.7654321/2,0.3333333+3.2468135/2],
        2.1234567*1.7654321*3.2468135)
    obj('curved_through_bore_mesh', CURVED,[-20,-15,-4],[20,15,4],
        (CURVE_VOL_MM3,CURVE_POLY_VOL_MM3),genus=1)
    for n in (12,64):
        av=math.pi*9*5
        pv=0.5*n*9*math.sin(2*math.pi/n)*5
        specimen,_=obj(f'cylinder_polyhedral_{n}',f'part=cyl(3,5,segs={n})\n',
                       [-3,-3,-2.5],[3,3,2.5],pv)
        add(f'cylinder_resolution_bound_{n}',
            'PASS' if 'volume_signed' in specimen and abs(av-specimen['volume_signed'])<=av-pv+OBJ_VOL_ATOL else 'FAIL',
            {'analytic_volume':av, 'theoretical_inscribed_volume':pv,
             'max_analytic_error':av-pv+OBJ_VOL_ATOL}, specimen.get('volume_signed'))

    unit_results={}
    for name, decl, sizes, flags in UNITS:
        ident='unit_'+name
        pp,rc,_=emit(ident,decl+f'part=box({sizes})\n','glb',flags)
        expected_lo=[-.0127,-.003175,-.00635]
        expected_hi=[.0127,.003175,.00635]
        observed={'returncode':rc}
        if rc==0 and pp.is_file():
            try:
                nodes=parse_glb(pp)
                observed.update(nodes['part'])
                unit_results[name]=observed
            except (ValueError,IndexError,KeyError,struct.error) as e:
                observed['parse_failure']=str(e)[:150]
        good=observed.get('minimum') is not None and coord_match(observed, expected_lo,expected_hi,GLB_COORD_ATOL_METRES)
        add(ident, 'PASS' if good else 'FAIL', {'minimum':expected_lo,'maximum':expected_hi,
            'unit':'metre (GLB)','axes':'x,z,-y','atol':GLB_COORD_ATOL_METRES}, observed)
    names=('mm','inch','meter','default')
    spans={k:[b-a for a,b in zip(v['minimum'],v['maximum'])] for k,v in unit_results.items()}
    matched=all(k in spans for k in names) and all(abs(x-y)<=2*GLB_COORD_ATOL_METRES for k in names
                                                    for x,y in zip(spans['mm'],spans[k]))
    add('cross_unit_physical_equivalence','PASS' if matched else 'FAIL',
        {'widths_m':[.0254,.00635,.0127], 'unit_sources':names},spans)

    produce_native()

    negative('invalid_grammar','part = box(4,,3)\n')
    negative('unknown_operator','part = box(2,3,4) | no_such_operation()\n')
    negative('negative_size','part = box(-2,3,4)\n')
    negative('nonfinite_numeric_expression','part = box(pow(-8,1/3),3,4)\n')
    negative('invalid_unit','units("not_a_unit")\npart=box(2,3,4)\n')
    negative('unsupported_export_format','part=box(2,3,4)\n',suffix='invalid')
    parent_file=out/'ordinary_file'
    parent_file.write_text('unchanged synthetic sentinel\n',encoding='utf-8')
    rc,_=run(['eval','--strict','--no-fs','--out','ordinary_file/child.obj','-'],
             'invalid_output_parent','part=box(2,3,4)\n')
    unchanged=(parent_file.read_text()=='unchanged synthetic sentinel\n')
    add('invalid_output_parent','PASS' if rc==1 and unchanged else 'FAIL',
        {'returncode':1,'sentinel_unchanged':True},{'returncode':rc,'sentinel_unchanged':unchanged})
    # Ordinary user input denial only. Existing disposable asset, no traversal,
    # private data, credential probing, or unexpected execution requests.
    (out/'disposable.obj').write_text(
        'v 0 0 0\nv 2 0 0\nv 0 3 0\nv 0 0 4\n'
        'f 1 3 2\nf 1 2 4\nf 1 4 3\nf 2 3 4\n')
    code='part=load("disposable.obj")\n'
    out_asset=out/'loaded_disposable.obj'
    rc,_=run(['eval','--strict','--allow-import-dir','.',
              '--out',out_asset.name,'-'],'allow_owned_local_asset',code)
    got={'returncode':rc,'output_exists':out_asset.exists()}
    good=False
    if rc==0 and out_asset.is_file():
        try:
            pts,parts=obj_model(out_asset)
            m=mesh_metrics(pts,[f for g in parts.values() for f in g])
            got.update(m)
            good=obj_match(m,[0,0,0],[2,3,4],4,4,1,0)
        except (ValueError,IndexError) as e:
            got['parse_failure']=str(e)[:150]
    add('allow_owned_local_asset','PASS' if good else 'FAIL',
        'explicit allowed synthetic tetrahedron exists; bbox XYZ (0,0,0)..(2,3,4), volume 4',got)
    negative('no_fs_denies_existing_local_asset',code)
    obj('explicit_checkpoint_rollback',
        'part=box(2,3,4)\ncheckpoint("stored")\npart=box(5,6,7)\nrollback("stored")\nresult=part\n',
        [-1,-1.5,-2],[1,1.5,2],24)
    add('failed_eval_rollback_cross_call','NOT_RUN',
        'automatic rollback after failed eval in same public stateful process',
        'CLI creates a new process per eval; explicit checkpoint/rollback above is separate')
    add('qualify_live_services','NOT_RUN','network/service security or availability','out of scope')

    # Fresh process per trial, warmed filesystem cache, same host and harness.
    # Startup is --version, eval-only has no output, export includes ephemeral fs.
    scenarios=(('startup', ['--version'],None),
               ('small_eval', ['eval','--strict','--no-fs','-'],ortho),
               ('small_obj', ['eval','--strict','--no-fs','--out','timing_small.obj','-'],ortho),
               ('moderate_eval', ['eval','--strict','--no-fs','-'],
                'part=box(96,36,8) | cut(cyl(2,16,segs=24),at=['
                +','.join(f'({x},{y},0)' for y in (-8,0,8) for x in (-32,-24,-16,-8,0,8,16,24,32))+'])\n'),
               ('moderate_obj', ['eval','--strict','--no-fs','--out','timing_moderate.obj','-'],None))
    summaries={}
    moderate=scenarios[-2][2]
    for label,args,script in scenarios:
        if label=='moderate_obj':
            script=moderate
        samples, codes = [], []
        for i in range(5):
            if '--out' in args:
                (out/args[args.index('--out')+1]).unlink(missing_ok=True)
            rc,t=run(args, f'{label}_{i+1}', script)
            samples.append(round(t,5))
            codes.append(rc)
        expect='all five exit 0; time measures successful workload'
        details={'n':5,'elapsed_ms':samples,'median_ms':round(statistics.median(samples),5),
                 'range_ms':[min(samples),max(samples)], 'exit_codes':codes}
        if '--out' in args:
            artifact=out/args[args.index('--out')+1]
            details['last_output_bytes']=artifact.stat().st_size if artifact.is_file() else None
        summaries[label]=details
        add('timing_'+label, 'PASS' if not any(codes) else 'FAIL', expect,details)

    return publish(summaries)


if __name__=='__main__':
    raise SystemExit(main())

