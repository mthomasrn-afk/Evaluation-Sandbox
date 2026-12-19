import ctypes,json,os,pathlib,sys
p=pathlib.Path(sys.argv[1])
sys.path.insert(0,str(p/"product"))
import fixtures, fslr
os.environ.update(TEMP=str(p/"scratch"),TMP=str(p/"scratch"),TMPDIR=str(p/"scratch"))
win=ctypes.WinDLL("kernel32",use_last_error=True).CreateSymbolicLinkW
win.argtypes=[ctypes.c_wchar_p,ctypes.c_wchar_p,ctypes.c_uint32]
win.restype=ctypes.c_ubyte
errors=[]
def legacy_privilege_required(target,link,*,target_is_directory=False):
    # Native test control: do not request the Developer Mode unprivileged opt-in.
    if not win(os.fspath(link),os.fspath(target),int(target_is_directory)):
        code=ctypes.get_last_error()
        errors.append(code)
        raise ctypes.WinError(code)
original=fixtures.os.symlink
try:
    fixtures.os.symlink=legacy_privilege_required
    code,report=fslr.run("permission")
finally:
    fixtures.os.symlink=original
data={"exit":code,"is_admin":bool(ctypes.windll.shell32.IsUserAnAdmin()),"report":report,
      "scratch_empty":not list((p/"scratch").iterdir()),"native_errors":errors,"stderr_present":False}
(p/"result/observation.json").write_text(json.dumps(data,sort_keys=True))
