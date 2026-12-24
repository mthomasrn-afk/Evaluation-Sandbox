#!/usr/bin/env python3
"""Dependency-free LDraw track geometry audit. No physical-fit certification."""
import argparse, json, math, pathlib, sys
from collections import Counter

TRACK_PART = "57518.dat"
SPROCKET_PART = "57519.dat"

def parse_mpd(path):
    models = {}
    current = None
    for line_no, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(),1):
        s=raw.strip()
        if s.upper().startswith("0 FILE "):
            current=s[7:].strip().lower()
            if current in models: raise ValueError("duplicate submodel: "+current)
            models[current]=[]
        elif s.startswith("1 "):
            x=s.split()
            if len(x)!=15: raise ValueError(f"invalid LDraw type 1 at line {line_no}: {len(x)} tokens")
            rec={"color":x[1],"position":tuple(float(v) for v in x[2:5]),
                 "rotation":tuple(float(v) for v in x[5:14]),"part":x[14].lower()}
            models.setdefault(current or "main",[]).append(rec)
    return models

def geometry(path, expected_pitch=None):
    models=parse_mpd(path)
    all_parts=[p for ps in models.values() for p in ps]
    links=[]
    report={"file":path.name,"submodels":len(models),"references":len(all_parts),
            "part_counts":dict(Counter(p["part"] for p in all_parts)),
            "status":"UNQUALIFIED","limitations":[]}
    for name, parts in models.items():
        subset=[p for p in parts if p["part"]==TRACK_PART]
        if subset: links.append((name,subset))
    track_results=[]
    for name, parts in links:
        points=[p["position"] for p in parts]
        distances=[math.dist(points[i],points[(i+1)%len(points)]) for i in range(len(points))]
        dets=[]
        orth_errs=[]
        for p in parts:
            a=p["rotation"]; M=[a[:3],a[3:6],a[6:9]]
            det=(M[0][0]*(M[1][1]*M[2][2]-M[1][2]*M[2][1])
               - M[0][1]*(M[1][0]*M[2][2]-M[1][2]*M[2][0])
               + M[0][2]*(M[1][0]*M[2][1]-M[1][1]*M[2][0]))
            dets.append(det)
            orth_errs.append(max(abs(sum(M[i][k]*M[j][k] for k in range(3))-(1 if i==j else 0)) for i in range(3) for j in range(3)))
        avg=sum(distances)/len(distances)
        track_results.append({"submodel":name,"links":len(parts),
          "center_spacing_min_ldu":round(min(distances),5),
          "center_spacing_max_ldu":round(max(distances),5),
          "center_spacing_mean_ldu":round(avg,5),
          "spacing_spread_ldu":round(max(distances)-min(distances),5),
          "rotation_orthogonality_error_max":round(max(orth_errs),6),
          "rotation_determinant_min":round(min(dets),6),
          "rotation_determinant_max":round(max(dets),6)})
    report["tracks"]=track_results
    report["sprockets"]=sum(p["part"]==SPROCKET_PART for p in all_parts)
    if len(track_results)!=2: report["limitations"].append("Expected exactly two track link submodels.")
    if report["sprockets"]!=4: report["limitations"].append("Expected four sprocket references.")
    if expected_pitch is None: report["limitations"].append("No independently measured real hinge pitch supplied.")
    else:
        for t in track_results:
            if abs(t["center_spacing_mean_ldu"]-expected_pitch)>0.02:
                report["limitations"].append("Center spacing does not match supplied hinge pitch: "+t["submodel"])
    for t in track_results:
        if t["spacing_spread_ldu"]>0.02: report["limitations"].append("Nonuniform link centers: "+t["submodel"])
        if t["rotation_orthogonality_error_max"]>0.001: report["limitations"].append("Non-orthogonal pose matrices: "+t["submodel"])
    report["limitations"] += [
      "Centerline spacing does NOT establish actual hinge-to-hinge connection.",
      "No tooth/chain meshing, 3D collision, load bearing, or physical articulation has been validated.",
      "Part coordinate origins and hinge axes must be confirmed against a pinned licensed parts library."
    ]
    return report

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("model",type=pathlib.Path)
    ap.add_argument("--pitch-ldu",type=float,default=None,help="Use ONLY with independently measured hinge pitch")
    ap.add_argument("--report",type=pathlib.Path,default=pathlib.Path("track-audit.json"))
    args=ap.parse_args()
    if not args.model.is_file():
        print("INPUT_MISSING: Add an independently reviewed public-safe MPD at "+str(args.model),file=sys.stderr)
        return 2
    result=geometry(args.model,args.pitch_ldu)
    args.report.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))
    structural_issues=[x for x in result["limitations"] if x.startswith(("Expected","Nonuniform","Non-orthogonal","Center spacing does not match"))]
    return 1 if structural_issues else 0

if __name__=="__main__": sys.exit(main())
