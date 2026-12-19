import ctypes, json, os, pathlib, subprocess, sys
p=pathlib.Path(sys.argv[1])
env=dict(os.environ,TEMP=str(p/'scratch'),TMP=str(p/'scratch'),TMPDIR=str(p/'scratch'))
run=subprocess.run([sys.executable,"-B",str(p/"product/fslr.py"),"--request-id","service"],capture_output=True,text=True,env=env,timeout=45)
out={"exit":run.returncode,"is_admin":bool(ctypes.windll.shell32.IsUserAnAdmin()),"stderr_present":bool(run.stderr), "report":json.loads(run.stdout),"scratch_empty":not list((p/'scratch').iterdir())}
(p/"result/observation.json").write_text(json.dumps(out,sort_keys=True))
