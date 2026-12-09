# SPDX-License-Identifier: MIT
"""Independently check a simple exported two-part scene through native Blender."""
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import sys
import tempfile
import time

import bpy
from mathutils import Vector

BBOX_TOL_M = 2e-7  # accounts for IEEE-754 float32 meshes/import transforms at cm scale.
VOL_TOL_M3 = 5e-11
WELD_M = 1e-8  # position weld when shading creates duplicate same-position indices.
COLOR_TOL = 2e-5
DELTA = (0.003, -0.002, .001)
PARTS = (
    ("alpha", (-.005, -.008, .007), (.015, .022, .015), 4.8e-6, "ochre", (.7, .3, .1)),
    ("beta", (.027, -.010, -.004), (.033, 0, .008), 7.2e-7, "slate", (.2, .4, .8)),
)
rows = []

def emit(check, passed, expect, actual):
    row = {"check": check, "status": ("PASS" if passed else "FAIL") if isinstance(passed, bool) else passed,
           "expected": expect, "observed": actual}
    rows.append(row)
    print("BLENDER_RESULT " + json.dumps(row, sort_keys=True, allow_nan=False), flush=True)

def closevec(a, b, tol=BBOX_TOL_M):
    return len(a) == len(b) and all(math.isfinite(x) and abs(x-y) <= tol for x,y in zip(a,b))

def linear(v):
    return v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4

def materials(obj):
    rows = []
    for slot in obj.material_slots:
        mat = slot.material
        if not mat:
            continue
        node = next((n for n in mat.node_tree.nodes if n.type == "BSDF_PRINCIPLED"), None) if mat.use_nodes else None
        c = list(node.inputs["Base Color"].default_value if node else mat.diffuse_color)
        rows.append({"name": mat.name, "rgb_linear": c[:3], "alpha": c[3]})
    return rows

def capture():
    bpy.context.view_layer.update()
    parts = []
    for obj in bpy.context.scene.objects:
        if obj.type != "MESH":
            continue
        mesh = obj.data
        verts = [obj.matrix_world @ v.co for v in mesh.vertices]
        if not verts or not all(math.isfinite(q) for p in verts for q in p):
            raise ValueError("empty or non-finite native positions")
        mesh.calc_loop_triangles()
        key = [tuple(round(float(q) / WELD_M) for q in p) for p in verts]
        signed, degenerate = 0.0, 0
        edges, directions = Counter(), Counter()
        origin = verts[0]
        for tri in mesh.loop_triangles:
            i, j, k = tri.vertices
            a, b, c = (verts[i]-origin, verts[j]-origin, verts[k]-origin)
            signed += a.dot(b.cross(c))/6
            ii, jj, kk = (key[v] for v in (i,j,k))
            if len({ii,jj,kk}) != 3 or (b-a).cross(c-a).length < 1e-15:
                degenerate += 1
            for x,y in ((ii,jj),(jj,kk),(kk,ii)):
                edges[tuple(sorted((x,y)))] += 1
                directions[(x,y)] += 1
        closed = bool(edges) and all(n==2 and directions[e]==1 and directions[e[::-1]]==1 for e,n in edges.items())
        parts.append({"name": obj.name, "native_location": list(obj.matrix_world.translation),
                      "bounds_m": [[min(p[i] for p in verts) for i in range(3)],
                                   [max(p[i] for p in verts) for i in range(3)]],
                      "signed_volume_m3": signed, "volume_m3": abs(signed),
                      "vertices": len(key), "welded_positions": len(set(key)),
                      "triangles": len(mesh.loop_triangles), "watertight_oriented_after_position_weld": closed,
                      "degenerate_triangles": degenerate, "materials": materials(obj)})
    return sorted(parts, key=lambda p:p["bounds_m"][0][0])

def expected(delta=(0,0,0), use_materials=True):
    result = []
    for index, (name, low, high, vol, mat, rgb) in enumerate(PARTS):
        lo, hi = [list(p) for p in (low, high)]
        if index == 0:
            lo, hi = [[v+q for v,q in zip(p,delta)] for p in (lo,hi)]
        want = {"name": name, "bounds_m": [lo,hi], "volume_m3": vol}
        if use_materials:
            want.update({"material":mat, "material_rgb_linear":[linear(v) for v in rgb]})
        result.append(want)
    return result

def check_parts(got, want):
    if len(got) != 2:
        return False
    for g,w in zip(got,want):
        if (g["name"] != w["name"] or
            not all(closevec(v,t) for v,t in zip(g["bounds_m"],w["bounds_m"])) or
            abs(g["volume_m3"]-w["volume_m3"]) > VOL_TOL_M3 or
            not g["watertight_oriented_after_position_weld"] or g["degenerate_triangles"]):
            return False
        if "material" in w and not any(m["name"] == w["material"] and
                closevec(m["rgb_linear"],w["material_rgb_linear"], COLOR_TOL)
                for m in g["materials"]):
            return False
    return True

def load(file):
    if file.suffix == ".glb":
        return bpy.ops.import_scene.gltf(filepath=str(file))
    return bpy.ops.wm.obj_import(filepath=str(file), global_scale=0.001,
                                 forward_axis="Y", up_axis="Z", use_split_objects=True)

def reset():
    bpy.ops.wm.read_factory_settings(use_empty=True)
    bpy.context.scene.unit_settings.system = "METRIC"
    bpy.context.scene.unit_settings.scale_length = 1.0

def main(data, report):
    desired = "4.5.17"
    actual = ".".join(map(str, bpy.app.version))
    emit("native_runtime_version", actual == desired, {"release": desired}, {"release": actual})
    want_glb = expected()
    first_pass = None
    for fmt in ("glb","obj"):
        want = want_glb if fmt == "glb" else expected(use_materials=False)
        reset()
        path = data / ("assembly." + fmt)
        details = {"api": "bpy.ops.import_scene.gltf (standard glTF metres / Y-up to Z-up)" if fmt == "glb" else
            "bpy.ops.wm.obj_import (source mm supplied externally; global_scale=0.001, forward=+Y, up=Z)",
            "bounds_tolerance_m":BBOX_TOL_M, "volume_tolerance_m3":VOL_TOL_M3,
            "position_weld_quantization_m":WELD_M, "parts":want, "object_count":2}
        if not path.is_file():
            emit("native_" + fmt + "_assembly", "BLOCKED", details, {"reason":"fixture missing"})
            continue
        try:
            t = time.perf_counter()
            result = load(path)
            got = capture()
            result_ok = bool("FINISHED" in result and check_parts(got,want))
            emit("native_" + fmt + "_assembly", result_ok, details,
                 {"parts":got, "operator_result": sorted(result), "mesh_count":len(got),
                  "scene_object_count":len(bpy.context.scene.objects), "scene_unit_scale":bpy.context.scene.unit_settings.scale_length,
                  "seconds":round(time.perf_counter()-t,6), "sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
                  "materials_policy": "glTF names plus analytic sRGB-to-linear; OBJ is geometry-only"})
            if fmt == "glb" and got:
                first_pass = path
        except Exception as e:
            emit("native_" + fmt + "_assembly", False, details, {"error_class":type(e).__name__})

    with tempfile.TemporaryDirectory(prefix="blender-probe-",dir=report.parent) as d:
        scratch = Path(d)
        if first_pass is None:
            emit("blend_edit_save_reopen", "BLOCKED", {"world_translation_delta_m":DELTA}, {"reason":"no imported GLB object"})
        else:
            reset()
            try:
                t=time.perf_counter()
                load(first_pass)
                obj = bpy.data.objects["alpha"]
                transform = obj.matrix_world.copy()
                transform.translation += Vector(DELTA)
                obj.matrix_world = transform
                before = capture()
                blend = scratch / "edited.blend"
                bpy.ops.wm.save_as_mainfile(filepath=str(blend))
                bpy.ops.wm.open_mainfile(filepath=str(blend),load_ui=False,use_scripts=False)
                after = capture()
                want = expected(DELTA)
                emit("blend_edit_save_reopen", check_parts(before,want) and check_parts(after,want),
                    {"native_mesh_count":2,"world_translation_delta_m":DELTA,"parts":want},
                    {"after_reopen_parts":after,"seconds":round(time.perf_counter()-t,6),
                     "sha256":hashlib.sha256(blend.read_bytes()).hexdigest()})
            except Exception as e:
                emit("blend_edit_save_reopen",False,{"world_translation_delta_m":DELTA},{"error_class":type(e).__name__})
        reset()
        malformed = scratch / "invalid.glb"
        malformed.write_bytes(b"not a glTF file\n")
        try:
            outcome = sorted(load(malformed))
        except Exception as e:
            outcome = [type(e).__name__]
        mesh_count = len([o for o in bpy.context.scene.objects if o.type == "MESH"])
        emit("malformed_glb_negative", "FINISHED" not in outcome and mesh_count == 0,
             {"accepted_objects":0,"operator_finishes":False},{"operator_result":outcome,"accepted_objects":mesh_count})
    report.write_text(json.dumps(rows,indent=2,sort_keys=True,allow_nan=False) + "\n")
    return 0 if all(x["status"] == "PASS" for x in rows) else 1

if __name__ == "__main__":
    args = sys.argv[sys.argv.index("--")+1:]
    raise SystemExit(main(Path(args[0]).resolve(), Path(args[1]).resolve()))
