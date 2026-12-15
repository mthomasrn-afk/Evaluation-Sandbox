#!/usr/bin/env python3
# SPDX-License-Identifier: MIT-0
"""Bounded Windows runner: only the bundled synthetic arithmetic fixture."""
import ctypes as c
from ctypes import wintypes as w
import hashlib, json, os, re, shutil, stat, struct, subprocess as sp, sys, tempfile, time, zipfile
from pathlib import Path, PurePosixPath

ASSET='https://github.com/x64dbg/x64dbg/releases/download/2026.05.27/snapshot_2026-05-27_12-11.zip'
ASSET_SHA='d41966dfc5b435a372798245300ca0ab7bb8e48bdbf48512c6fb20fcca427697'
FIXTURE_SHA='ee18a2d8f22839150d920aa5a83c3cfc0302ce1c63c6d015050824801947daee'
COMMIT='9c8ca1cae0b6d56cc44f31fddcb10e3b02ffbb87'
def check(ok,msg):
    if not ok: raise RuntimeError(msg)
def sha(path):
    with path.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def emit(**data):
    print(json.dumps(data,sort_keys=True),flush=True)
def unpack(a,to):
    with zipfile.ZipFile(a) as z:
        seen=set(); total=0
        for i in z.infolist():
            name=i.filename.rstrip('/')
            parts=name.split('/')
            check(bool(name) and all(re.fullmatch(r'[A-Za-z0-9_.+ ()-]+',p) and p not in {'.','..'} and not p.endswith(('.', ' ')) and not re.fullmatch(r'(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?',p,re.I) for p in parts),'unsafe zip member')
            check(name.casefold() not in seen and not stat.S_ISLNK(i.external_attr>>16),'ZIP collision or link')
            seen.add(name.casefold()); total+=i.file_size
        check(len(seen)<=300 and total<250_000_000,'ZIP bounds')
        check(z.testzip() is None,'ZIP CRC')
        z.extractall(to)
    q=list(to.rglob('commithash.txt'))
    check(len(q)==1 and q[0].read_text().strip()==COMMIT,'upstream commit')
def subprocess_env(work):
    d={k:os.environ[k] for k in ('SystemRoot','WINDIR','ComSpec') if k in os.environ}
    d.update(PATH=str(Path(os.environ['SystemRoot'])/'System32'), TEMP=str(work),
             TMP=str(work),USERPROFILE=str(work),APPDATA=str(work),LOCALAPPDATA=str(work))
    return d
def shellout(args,**kwargs):
    p=sp.run(args,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,encoding='utf-8',errors='replace',**kwargs)
    return p
def child_control(argv,wd,log,limit):
    """Assign a gated worker to a Windows Job before it can start any child."""
    k=c.WinDLL('kernel32',use_last_error=True)
    k.CreateJobObjectW.argtypes=[c.c_void_p,w.LPCWSTR]; k.CreateJobObjectW.restype=w.HANDLE
    k.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE]
    k.TerminateJobObject.argtypes=[w.HANDLE,w.UINT]
    k.CloseHandle.argtypes=[w.HANDLE]
    k.SetInformationJobObject.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD]
    k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD]; k.OpenProcess.restype=w.HANDLE
    k.WaitForSingleObject.argtypes=[w.HANDLE,w.DWORD]; k.WaitForSingleObject.restype=w.DWORD
    k.QueryInformationJobObject.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD,c.c_void_p]
    class Accounting(c.Structure):
        _fields_=[('times',c.c_longlong*4),('faults',w.DWORD),('total',w.DWORD),('active',w.DWORD),('terminated',w.DWORD)]
    class BasicLimits(c.Structure):
        _fields_=[('per_process',c.c_longlong),('per_job',c.c_longlong),('flags',w.DWORD),
                  ('min_ws',c.c_size_t),('max_ws',c.c_size_t),('active',w.DWORD),
                  ('affinity',c.c_size_t),('priority',w.DWORD),('scheduling',w.DWORD)]
    class ExtendedLimits(c.Structure):
        _fields_=[('basic',BasicLimits),('io',c.c_ulonglong*6),
                  ('process_memory',c.c_size_t),('job_memory',c.c_size_t),
                  ('peak_process_memory',c.c_size_t),('peak_job_memory',c.c_size_t)]
    job=k.CreateJobObjectW(None,None)
    check(job,'CreateJobObject failed')
    p=None; owned=False; timed=False; code=None; count=None; total=None
    try:
        limits=ExtendedLimits()
        limits.basic.flags=0x2000
        check(k.SetInformationJobObject(job,9,c.byref(limits),c.sizeof(limits)),'kill-on-close job setup failed')
        with log.open('wb') as out:
            p=sp.Popen([sys.executable,'-I',__file__,'--worker',*map(str,argv)],cwd=wd,
              env=subprocess_env(wd),stdin=sp.PIPE,stdout=out,stderr=sp.STDOUT)
            h=k.OpenProcess(0x100|0x1|0x100000,False,p.pid)
            check(h,'OpenProcess denied')
            try:
                owned=bool(k.AssignProcessToJobObject(job,h))
                check(owned,'AssignProcessToJobObject denied; refusing to start child')
            finally: k.CloseHandle(h)
            p.stdin.write(b'1'); p.stdin.close()
            try: code=p.wait(timeout=limit)
            except sp.TimeoutExpired:
                timed=True; check(k.TerminateJobObject(job,124),'terminate owned timeout job failed')
                code=p.wait(timeout=8)
            if not timed: check(k.TerminateJobObject(job,124),'owned-job cleanup failed')
            stop=time.monotonic()+3
            while time.monotonic()<stop:
                a=Accounting()
                check(k.QueryInformationJobObject(job,1,c.byref(a),c.sizeof(a),None),'job accounting failed')
                count=a.active; total=a.total
                if not count: break
                time.sleep(.05)
            check(count==0,'owned process did not exit')
    finally:
        if p is not None and p.poll() is None:
            if owned: k.TerminateJobObject(job,124)
            else: p.kill()
            p.wait(timeout=8)
        k.CloseHandle(job)
    return code,timed,total,count
def script_for(arch):
    stack=['testassert ecx==0xA, "arg one"','testassert edx==5, "arg two"'] if arch=='x64' else [
      'testassert [esp+4]==0xA, "arg one"','testassert [esp+8]==5, "arg two"']
    return '\n'.join(['testassert fixture:arithmetic!=0, "export address"',
      'bp fixture:arithmetic','run','testassert cip==fixture:arithmetic, "entry breakpoint"',
      *stack,'sti','testassert cip>fixture:arithmetic && cip<=fixture:arithmetic+0xF, "single instruction progress"',
      'testassert mod.base(cip)==mod.base(fixture:arithmetic), "step module"',
      'rtr','testassert eax==0x29, "return value"','run',''])
def main():
    check(os.name=='nt','Windows required')
    src=Path(__file__).with_name('fixture.c')
    check(sha(src)==FIXTURE_SHA,'fixture identity')
    with tempfile.TemporaryDirectory(prefix='arithmetic-') as td:
        work=Path(td); a=work/'snapshot.zip'
        fetch=shellout(['curl.exe','--fail','--location','--silent','--show-error','--proto','=https','--max-time','60',ASSET,'-o',str(a)],timeout=65)
        check(fetch.returncode==0 and a.is_file(),'public snapshot download: '+fetch.stdout[-800:])
        check(sha(a)==ASSET_SHA,'upstream archive SHA')
        unpack(a,work/'x64dbg')
        emit(snapshot_sha=ASSET_SHA,commit=COMMIT,fixture_source_sha=FIXTURE_SHA,python=sys.version.split()[0])
        pf=Path(os.environ['ProgramFiles(x86)'])
        vswhere=pf/'Microsoft Visual Studio'/'Installer'/'vswhere.exe'
        install=shellout([str(vswhere),'-latest','-products','*','-requires','Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-property','installationPath'],timeout=12)
        check(install.returncode==0 and install.stdout.strip(),'MSVC discovery')
        dev=Path(install.stdout.strip())/'Common7'/'Tools'/'VsDevCmd.bat'
        check(dev.is_file(),'VS developer command missing')
        failures=[]
        for arch,machine,sub in (('x86',0x14c,'x32'),('x64',0x8664,'x64')):
            try:
                d=work/arch; d.mkdir()
                shutil.copyfile(src,d/'fixture.c')
                (d/'arithmetic.def').write_text('EXPORTS\n'+('arithmetic=_arithmetic' if arch=='x86' else 'arithmetic')+'\n',encoding='ascii')
                (d/'build.cmd').write_text(f'@echo off\r\ncall "{dev}" -no_logo -host_arch=x64 -arch={arch}\r\nif errorlevel 1 exit /b 1\r\ncl /nologo /Bv /W4 /Od /Zi /MT fixture.c /link /DEF:arithmetic.def /INCREMENTAL:NO /OUT:fixture.exe\r\nif errorlevel 1 exit /b 1\r\ndumpbin /headers /exports fixture.exe\r\n',encoding='utf-8')
                build=shellout(['cmd.exe','/d','/c','build.cmd'],cwd=d,timeout=75)
                lines=[q.strip() for q in build.stdout.splitlines() if re.search(r'machine|arithmetic|Version|fatal error|error [CL][0-9]',q,re.I)]
                exe=d/'fixture.exe'
                check(build.returncode==0 and exe.is_file(),f'MSVC build {arch}: '+str(lines[-20:]))
                b=exe.read_bytes(); off=struct.unpack_from('<I',b,60)[0]
                check(b[off:off+4]==b'PE\0\0' and struct.unpack_from('<H',b,off+4)[0]==machine,'PE machine mismatch')
                check(any(re.match(r'^\d+\s+[0-9A-F]+\s+[0-9A-F]+\s+arithmetic(?:\s|$)',q,re.I) for q in lines),'named export not observed')
                direct=[shellout([str(exe),*args],cwd=d,timeout=8).returncode for args in ([],['invalid'])]
                check(direct==[41,7],'standalone exit mismatch')
                dbg=work/'x64dbg'/'release'/sub/'headless.exe'
                check(dbg.is_file(),'pinned headless path missing')
                emit(architecture=arch,compiler_export=lines[:24],pe_machine=hex(machine),fixture_sha=sha(exe),standalone_exits=direct,headless_sha=sha(dbg))
                for sample in ('positive-1','positive-2','negative'):
                    try:
                        box=d/sample; box.mkdir()
                        profile=box/'profile'; profile.mkdir()
                        script=box/'case.txt'
                        script.write_text(script_for(arch) if sample!='negative' else 'testassert 0, "intentional false assertion"\n',encoding='ascii')
                        log=box/'headless.log'
                        args=[dbg,'-testing','-userdir',profile,'-cf',script]
                        if sample!='negative': args.append(exe)
                        code,timed,total,active=child_control(args,box,log,32)
                        data=log.read_text(encoding='utf-8',errors='replace')
                        final=re.findall(r'\[x64dbg-test\] FINAL status=(pass|fail) asserts=(\d+)(?: reason=(\w+))?',data)
                        events=re.findall(r'Process stopped with exit code 0x29 \(41\)',data)
                        emit(architecture=arch,case=sample,wrapper_exit=code,timeout=timed,job_processes=total,job_active_after=active,final=final,native_target_exit_41=len(events),log_tail=data[-2400:])
                        if sample=='negative': check(not timed and final==[('fail','1','assert_failed')],'negative assertion control')
                        else: check(not timed and code==0 and final==[('pass','7','')] and len(events)==1,'positive native assertion or target-exit check')
                    except Exception as e:
                        failures.append(f'{arch}/{sample}: {e}')
            except Exception as e: failures.append(f'{arch}: {e}')
        try:
            log=work/'timeout.log'
            args=[sys.executable,'-I','-c','import time; print("OWNED_SLEEP_STARTED", flush=True); time.sleep(60)']
            code,timed,total,active=child_control(args,work,log,4)
            observed='OWNED_SLEEP_STARTED' in log.read_text()
            emit(case='owned-timeout',timeout=timed,wrapper_exit=code,job_processes=total,job_active_after=active,synthetic_child_started=observed)
            check(timed and observed and total>=2 and active==0,'timeout cleanup')
        except Exception as e: failures.append(f'timeout: {e}')
        emit(failures=failures)
        return 1 if failures else 0
if __name__=='__main__':
    if len(sys.argv)>2 and sys.argv[1]=='--worker':
        if sys.stdin.buffer.read(1)!=b'1': sys.exit(88)
        sys.exit(sp.run(sys.argv[2:],stdin=sp.DEVNULL).returncode)
    sys.exit(main())
