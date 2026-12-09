# SPDX-License-Identifier: MIT
"""Read independently authored interchange fixtures using native FreeCAD/Part."""
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tempfile
import time

import FreeCAD as App
import Part

# Preregistered physical oracle, in mm. Unit fixtures are a single 1 x 0.5 x 0.25 inch box.
DIM_TOL = 0.002  # STEP decimal coordinates and native reader allowances.
RECT = ((-7, -10, -13), (13, 20, 27), (23999.98, 24000.02))
BORE_EXACT = 9600 - math.pi * 4**2 * 8
BORE_POLY = 9600 - 16 * 32 * math.sin(2 * math.pi / 32) * 8 / 2
CURVED = ((-20, -15, -4), (20, 15, 4), (BORE_EXACT - .02, BORE_POLY + .02))
U_VOL = 25.4 * 12.7 * 6.35
UNITS = ((-12.7, -6.35, -3.175), (12.7, 6.35, 3.175), (U_VOL - .1, U_VOL + .1))
SHIFT = (4.5, -2.5, 3.0)

rows = []

def emit(id_, passed, expected, observed):
    row = {"check": id_, "status": ("PASS" if passed else "FAIL") if isinstance(passed, bool) else passed,
           "expected": expected, "observed": observed}
    rows.append(row)
    print("FREECAD_RESULT " + json.dumps(row, sort_keys=True, allow_nan=False), flush=True)

def bounded(x, target, tol=DIM_TOL):
    return len(x) == len(target) and all(math.isfinite(v) and abs(v - w) <= tol for v, w in zip(x, target))

def inspect(shape):
    if shape.isNull():
        raise ValueError("null shape")
    b = shape.BoundBox
    counts = {}
    for face in shape.Faces:
        name = type(face.Surface).__name__
        counts[name] = counts.get(name, 0) + 1
    return {"bounds_mm": [[b.XMin, b.YMin, b.ZMin], [b.XMax, b.YMax, b.ZMax]],
            "axis_lengths_mm": [b.XLength, b.YLength, b.ZLength],
            "volume_mm3": shape.Volume, "shape_type": shape.ShapeType,
            "valid": bool(shape.isValid()), "solid_count": len(shape.Solids),
            "shell_count": len(shape.Shells), "shells_closed": all(s.isClosed() for s in shape.Shells),
            "vertices": len(shape.Vertexes), "edges": len(shape.Edges), "surfaces": counts,
            "placement_mm": list(shape.Placement.Base)}

def expected_record(spec):
    lo, hi, vols = spec
    return {"bounds_mm": [lo, hi], "tolerance_mm": DIM_TOL, "volume_interval_mm3": vols,
            "solid_count": 1, "valid_closed_shells": True}

def matches(metric, spec):
    lo, hi, vol = spec
    return (bounded(metric["bounds_mm"][0], lo) and bounded(metric["bounds_mm"][1], hi)
            and vol[0] <= metric["volume_mm3"] <= vol[1] and metric["valid"]
            and metric["solid_count"] == 1 and metric["shell_count"] >= 1 and metric["shells_closed"])

def read(file, label, spec):
    if not file.is_file():
        emit(label, "BLOCKED", expected_record(spec), {"fixture": file.name, "error": "fixture missing"})
        return None, None
    t = time.perf_counter()
    try:
        raw = file.read_bytes()
        shape = Part.read(str(file))
        obs = inspect(shape)
        obs.update({"seconds": round(time.perf_counter()-t, 6),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "step_schema": (re.search(rb"FILE_SCHEMA\(\(\s*'([A-Z0-9_]+)'", raw) or [b"", b"unknown"])[1].decode(),
                    "step_cylindrical_surface_entities": len(re.findall(rb"=\s*CYLINDRICAL_SURFACE\(", raw)),
                    "step_faceted_brep_entities": len(re.findall(rb"=\s*FACETED_BREP\(", raw)),
                    "step_advanced_face_entities": len(re.findall(rb"=\s*ADVANCED_FACE\(", raw)),
                    "units_token": ".MILLI.,.METRE." if b".MILLI.,.METRE." in raw else
                        ("conversion_based_length_unit" if b"CONVERSION_BASED_UNIT" in raw else "check declaration"),
                    "import_api": "Part.read"})
        emit(label, bool(matches(obs, spec)), expected_record(spec), obs)
        return shape, obs
    except Exception as err:
        emit(label, False, expected_record(spec), {"error_class": type(err).__name__})
        return None, None

def main(data, report):
    ver = App.Version()
    observed_version = ".".join(ver[:3])
    effective_version = "26.3.0"
    emit("native_runtime_version", observed_version == effective_version,
         {"release": effective_version}, {"release": observed_version, "python": sys.version.split()[0],
          "occt_version": str(getattr(Part, "OCC_VERSION", "not exposed"))})

    rect, rm = read(data / "rect.step", "step_rect_native_reopen", RECT)
    curved, cm = read(data / "curved.step", "step_bore_native_reopen", CURVED)
    if cm is not None:
        # Both independently modelled valid representations are allowed; distinguish them explicitly.
        s = cm["surfaces"]
        if s.get("Cylinder", 0):
            kind, volume_ok = "analytic cylinder", abs(cm["volume_mm3"]-BORE_EXACT) <= .02
        elif set(s) == {"Plane"}:
            kind, volume_ok = "planar facets", abs(cm["volume_mm3"]-BORE_POLY) <= .02
        else:
            kind, volume_ok = "other or unsupported", False
        # Probe void near center and material well away from the hole, not just entity names.
        center_is_void = not curved.isInside(App.Vector(0, 0, 0), 1e-6, True)
        stock_present = curved.isInside(App.Vector(12, 0, 0), 1e-6, True)
        emit("step_bore_representation", bool(volume_ok and center_is_void and stock_present),
             {"allowed_native_representations": ["analytic cylinder", "planar facets"],
              "analytic_volume_mm3": BORE_EXACT, "32_segment_polygon_volume_mm3": BORE_POLY,
              "volume_tolerance_mm3": .02, "center_void": True, "off_center_stock": True},
             {"representation": kind, "native_surfaces": s, "volume_mm3": cm["volume_mm3"],
              "center_void": center_is_void, "off_center_stock": stock_present,
              "parametric_history": "not imported by Part.read; editable B-rep is separate"})
    else:
        emit("step_bore_representation", "BLOCKED", {"native_geometry": True}, {"reason": "no reopened solid"})
    for unit in ("mm", "inch", "meter", "default"):
        read(data / ("unit-" + unit + ".step"), "step_physical_units_" + unit, UNITS)

    with tempfile.TemporaryDirectory(prefix="freecad-probe-", dir=report.parent) as td:
        tmp = Path(td)
        bad = tmp / "invalid.step"
        bad.write_text("This is not an ISO 10303-21 interchange file.\n", encoding="ascii")
        try:
            rejected = Part.read(str(bad)).isNull()
            kind = "null shape" if rejected else "loaded non-null shape"
        except Exception as err:
            rejected, kind = True, type(err).__name__
        emit("step_malformed_negative", rejected, {"no_accepted_shape": True}, {"result": kind})

        if rect is not None:
            try:
                t = time.perf_counter()
                edited = rect.copy()
                edited.translate(App.Vector(*SHIFT))
                out = tmp / "edited.step"
                edited.exportStep(str(out))
                shifted = (tuple(x + d for x, d in zip(RECT[0], SHIFT)),
                           tuple(x + d for x, d in zip(RECT[1], SHIFT)), RECT[2])
                edited_shape = Part.read(str(out))
                mo = inspect(edited_shape)
                mo.update({"seconds": round(time.perf_counter()-t, 6),
                           "input_unchanged": bounded(inspect(rect)["bounds_mm"][0], RECT[0]),
                           "sha256": hashlib.sha256(out.read_bytes()).hexdigest(), "shift_mm": SHIFT})
                emit("step_edit_reexport_reopen", bool(matches(mo, shifted) and mo["input_unchanged"]),
                    expected_record(shifted), mo)
            except Exception as err:
                emit("step_edit_reexport_reopen", False, {"shift_mm": SHIFT}, {"error_class": type(err).__name__})
        else:
            emit("step_edit_reexport_reopen", "BLOCKED", {"shift_mm": SHIFT}, {"reason": "no reopened rectangle"})
    report.write_text(json.dumps(rows, indent=2, sort_keys=True, allow_nan=False) + "\n")
    return 0 if all(r["status"] == "PASS" for r in rows) else 1

if __name__ == "__main__":
    args = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else sys.argv[1:]
    raise SystemExit(main(Path(args[0]).resolve(), Path(args[1]).resolve()))
