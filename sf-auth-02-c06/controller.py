"""Render only the fixed, trusted profiles on a standard hosted runner."""
import argparse, hashlib, importlib.metadata, io, json, os, pathlib, stat, tempfile, zipfile

P=pathlib.Path
APP=P(__file__).resolve().parent
PROFILES=json.loads((APP/'profiles.json').read_bytes())
DEFAULT=object()

def sha(b):return hashlib.sha256(b).hexdigest()
def enc(d):return json.dumps(d,sort_keys=True).encode()+b'\n'
def digest_tree(files):return {n:sha(b) for n,b in files.items()}

def collect(root):
    result={}
    if not root.is_dir() or root.is_symlink() or root.is_junction():raise ValueError('unsafe template or output root')
    for p in root.rglob('*'):
        s=p.lstat()
        if stat.S_ISLNK(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400:
            raise ValueError('link or reparse point')
        if stat.S_ISDIR(s.st_mode):continue
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:raise ValueError('nonordinary file')
        result[p.relative_to(root).as_posix()]=p.read_bytes()
    return result

def validate_dest(path):
    for parent in path.absolute().parents:
        if parent.is_symlink() or parent.is_junction():raise ValueError('unsafe destination path')
    if os.path.lexists(path):raise FileExistsError('destination already exists')
    if not path.parent.is_dir():raise ValueError('destination parent does not exist')

def save(path,files):
    validate_dest(path)
    mem=io.BytesIO()
    with zipfile.ZipFile(mem,'w') as z:
        for n,b in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3
            z.writestr(i,b)
    with path.open('xb') as f:f.write(mem.getvalue())
    with zipfile.ZipFile(path) as z:
        if z.testzip() is not None or z.namelist()!=sorted(files) or {n:z.read(n) for n in z.namelist()}!=files:
            raise ValueError('ZIP readback')
    return sha(mem.getvalue())
def plan(profile, recipe):
    import re
    if not isinstance(recipe,dict) or set(recipe)!={'mode','release_id','source_path','source_text','source_sha256'}:raise ValueError('recipe shape')
    if recipe['mode']!='PLAN_ONLY' or recipe['release_id']!=PROFILES[profile]['answers']['release_id']:raise ValueError('recipe scope')
    if not isinstance(recipe['source_path'],str) or not re.fullmatch(r'[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*[.]txt',recipe['source_path']):raise ValueError('source path')
    if not isinstance(recipe['source_text'],str) or not recipe['source_text'] or len(recipe['source_text'].encode())>4096:raise ValueError('source missing or oversized')
    if sha(recipe['source_text'].encode())!=recipe['source_sha256']:raise ValueError('source identity')
    return {'mode':'PLAN_ONLY','release_id':recipe['release_id'],'source':{'path':recipe['source_path'],'bytes':len(recipe['source_text'].encode()),'sha256':recipe['source_sha256']},'required_artifacts':['EVIDENCE_REQUIRED.md','MANIFEST_CLOSEOUT.json','MANIFEST_PRODUCT.json','RELEASE_RECIPE.json'],'released':False}

def render(profile,dest,recipe=None,*,answers=DEFAULT,deps=None):
    if not isinstance(profile,str) or profile not in PROFILES:raise ValueError('unknown profile')
    row=PROFILES[profile]
    if answers is DEFAULT:answers=row['answers']
    if not isinstance(answers,dict) or answers!=row['answers']:raise ValueError('wrong profile or invalid answers')
    if profile=='cp08': extra=plan(profile,recipe)
    elif recipe is None: extra=None
    else: raise ValueError('unexpected recipe')
    validate_dest(dest)
    base=APP/'deps' if deps is None else P(deps)
    tpl=base/'templates'/profile
    if digest_tree(collect(tpl))!=row['members']:raise ValueError('template integrity')
    if importlib.metadata.version('copier')!='9.18.2':raise ValueError('Copier identity')
    from copier import Settings, run_copy
    with tempfile.TemporaryDirectory(prefix='copier-trusted-') as work:
        out=P(work)/'out';out.mkdir()
        run_copy(str(tpl.resolve(strict=True)),out,data=answers,settings=Settings(),defaults=True,
                 overwrite=False,unsafe=False,skip_tasks=True,quiet=True)
        observed=collect(out)
        if digest_tree(observed)!=row['outputs']:raise ValueError('output oracle mismatch')
        if digest_tree(collect(tpl))!=row['members']:raise ValueError('template mutation')
        if extra is not None:observed['PLAN_INPUTS.json']=enc(extra)
        return save(dest,observed),{'profile':profile,'answers_sha256':sha(enc(answers)),
                                   'outputs':digest_tree(observed)}

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('profile',choices=sorted(PROFILES));p.add_argument('output',type=P)
    p.add_argument('--recipe',type=P);p.add_argument('--answers',type=P)
    a=p.parse_args()
    try:
        print(render(a.profile,a.output,json.loads(a.recipe.read_bytes()) if a.recipe else None,
                     answers=json.loads(a.answers.read_bytes()) if a.answers else DEFAULT)[0])
    except (OSError,ValueError,RuntimeError) as exc:
        p.exit(20,f'DENIED: {exc}\n')
