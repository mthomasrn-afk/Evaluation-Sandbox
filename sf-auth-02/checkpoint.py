"""Recovery of synthetic caller-owned checkpoint payloads, not protected project state."""
import json, pathlib, sys
from controller import enc,sha,save
def recover(state,expected,output):
    raw=state.read_bytes()
    if sha(raw)!=expected:raise ValueError('checkpoint integrity')
    d=json.loads(raw)
    if set(d)!={'kind','completed','next','payload'} or d['kind']!='synthetic-reference' or d['completed']!=['G1'] or d['next']!='G2' or not isinstance(d['payload'],str):
        raise ValueError('incomplete checkpoint')
    return save(output,{'payload.txt':d['payload'].encode()})
if __name__=='__main__':print(recover(pathlib.Path(sys.argv[1]),sys.argv[2],pathlib.Path(sys.argv[3])))
