#!/usr/bin/env python3
"""Bounded ScanCode smoke fixture. Requires separately installed ScanCode."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "fixtures" / "apache_sample.py"

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scancode", default="scancode")
    args = parser.parse_args()
    if not FIXTURE.is_file():
        print("BLOCKED: missing synthetic fixture")
        return 2
    with tempfile.TemporaryDirectory(prefix="scancode-fixture-") as d:
        result_file = Path(d) / "result.json"
        try:
            proc = subprocess.run(
                [args.scancode, "--license", "--json-pp", str(result_file), str(FIXTURE)],
                capture_output=True, text=True, timeout=180, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"BLOCKED: scanner not executable: {exc}")
            return 2
        if proc.returncode != 0 or not result_file.is_file():
            print(f"BLOCKED: scan failed (exit {proc.returncode}); {proc.stderr[:300]}")
            return 2
        try:
            report = json.loads(result_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"FAIL: invalid scanner JSON: {exc}")
            return 1
        files = report.get("files", [])
        found = []
        for entry in files:
            if entry.get("type") != "file":
                continue
            for detection in entry.get("license_detections", []) or []:
                found.append(str(detection.get("license_expression", "")))
            for match in entry.get("licenses", []) or []:
                found.append(str(match.get("key", "")))
        if any("apache-2.0" in expression.lower() for expression in found):
            print("PASS: synthetic Apache-2.0 finding detected (smoke test only)")
            return 0
        print("FAIL: no Apache-2.0 license finding in output")
        return 1

if __name__ == "__main__":
    sys.exit(main())
