"""Static synthetic observation and digest checks; launches no child processes."""
import hashlib
import json
import pathlib
import sys
import zipfile

def hash_bytes(data):
    return hashlib.sha256(data).hexdigest()

def digest(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def emit(value):
    print('WITNESS ' + json.dumps(value, sort_keys=True), flush=True)

action, *args = sys.argv[1:]
if action == 'child':
    print('SYNTHETIC_CHILD_EXIT_37', file=sys.stderr, flush=True)
    sys.exit(37)
if action == 'extra':
    print('EXTRA_PROVIDER_OK', flush=True)
    sys.exit(0)
if action == 'verify':
    path, expected = args
    actual = digest(path)
    emit({'kind': 'dependency_sha256', 'file': pathlib.Path(path).name, 'expected': expected, 'actual': actual, 'match': expected == actual})
    sys.exit(0 if expected == actual else 11)
if action == 'observe':
    arm, case, attempt, code, path, start, end, log = args
    p = pathlib.Path(path)
    raw = pathlib.Path(log).read_bytes()
    output = {'kind':'case', 'arm':arm, 'case':case, 'attempt':attempt, 'exit':int(code), 'start':start, 'end':end,
              'stdout_stderr_text':raw.decode('utf-8', errors='replace'), 'log_sha256':hash_bytes(raw), 'archive_present':p.is_file()}
    if p.is_file():
        output['archive_sha256'] = digest(p)
        try:
            with zipfile.ZipFile(p) as z:
                members = z.namelist()
                output['member_sha256'] = {name: hash_bytes(z.read(name)) for name in members}
                expected = json.loads(pathlib.Path('oracle.json').read_bytes())
                output['oracle_pass'] = len(members) == len(expected) and output['member_sha256'] == expected
        except (ValueError, OSError, zipfile.BadZipFile) as exc:
            output['oracle_pass'] = False
            output['archive_error'] = str(exc)
    emit(output)
else:
    raise SystemExit('unknown static observation action')
