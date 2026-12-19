import ctypes, hashlib, json, os, platform, stat, subprocess, sys, tempfile
from pathlib import Path

product=Path(sys.argv[1]).absolute()
sys.path.insert(0,str(product))
import fixtures as fx
import fslr

def cli(rid, stage):
    env=dict(os.environ,TMP=str(stage),TEMP=str(stage),TMPDIR=str(stage))
    p=subprocess.run([sys.executable,"-B",str(product/"fslr.py"),"--request-id",rid],capture_output=True,text=True,timeout=45,env=env)
    data=json.loads(p.stdout)
    assert p.stderr=='' and not list(stage.iterdir())
    return p.returncode,data

def mark(label,data):
    print("FSLR_EVIDENCE "+json.dumps({"case":label, "observations":data},sort_keys=True),flush=True)

mark("native_token",{"is_admin":bool(ctypes.windll.shell32.IsUserAnAdmin()),"os":platform.release(),"python":platform.python_version()})
with tempfile.TemporaryDirectory(prefix="FSLR2 native oracle ") as t:
    td=Path(t)
    code, x=cli("native",td)
    mark("actual_cli",{"exit":code,"result":x,"empty_parent":not list(td.iterdir())})
    code2,x2=cli("native",td)
    assert (code,x)==(code2,x2)
    mark("deterministic_repeat",{"identical_result":True})
    assert code==0 and x["objective_disposition"]=="READY_NATIVE_WINDOWS_LINK_FIXTURES"
    assert x["cleanup"]["complete"] and x["cleanup"]["sentinel_verified_after_link_removal"]
    assert set(x["cleanup"]["removed_links"])==set(fx.KINDS)
    assert [a["reparse_tag"] for a in x["fixtures"]]==["0xa000000c","0xa000000c","0xa0000003"]
    assert all(a["verified"] for a in x["fixtures"])
    assert cli("../reject",td)[0]==10

    # Independent lstat/byte checks while actual successor fixtures still exist.
    stage=td/"case";stage.mkdir()
    fx.setup_fixtures(stage,"oracle",list(fx.KINDS))
    root=stage/"LRR_oracle";obs=root/"observed";sent=root/"external"/"sentinel.dat"
    expected=b"PROJ0072_LINK_SENTINEL_v1\noracle"
    tags={"file_symlink":0xA000000C,"directory_symlink":0xA000000C,"junction":0xA0000003}
    independent={}
    for name,tag in tags.items():
        p=obs/name;st=p.lstat(); target=sent if name=="file_symlink" else sent.parent
        assert st.st_reparse_tag==tag and st.st_file_attributes&stat.FILE_ATTRIBUTE_REPARSE_POINT
        assert bool(st.st_file_attributes&stat.FILE_ATTRIBUTE_DIRECTORY)==(name!="file_symlink")
        assert os.path.samefile(p,target)
        independent[name]="%08x"%st.st_reparse_tag
    sibling=td/"unowned.txt";sibling.write_bytes(b"outer-synthetic-sentinel")
    assert sent.read_bytes()==expected
    disposition=fslr.cleanup(stage,"oracle")
    assert disposition["complete"] and disposition["sentinel_verified_after_link_removal"]
    assert not stage.exists() and sibling.read_bytes()==b"outer-synthetic-sentinel"
    mark("independent_native_oracle",{"tags":independent,"target_identity":"PASS","both_sentinels":"PASS","owned_cleanup":"PASS"})

    # Unknown leaf: do not delete it; leave residue and report failed cleanup.
    stage=td/"adverse";stage.mkdir(); owned=stage/"LRR_adverse";owned.mkdir(); obs=owned/"observed";obs.mkdir()
    unknown=obs/"unknown.dat";unknown.write_bytes(b"untouched")
    rejection=fslr.cleanup(stage,"adverse")
    assert not rejection["complete"] and unknown.read_bytes()==b"untouched"
    unknown.unlink();obs.rmdir();owned.rmdir();stage.rmdir()
    mark("unknown_leaf_preservation",{"cleanup_result":rejection,"unchanged":True})
