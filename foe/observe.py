"""B01 observation contract projection, no token estimates or event fabrication."""
import argparse,json,pathlib
import a12_bridge as b
C=json.loads((pathlib.Path(__file__).resolve().parent/"observation_categories.json").read_bytes())["categories"]
def validate_and_project(events,evidence_root=None):
    b.require(type(events)is list and len(events)<=100000,"EVENTS_INVALID")
    seen={};totals={};observed_transfer_bytes=0;unknown_transfers=0;unique_content={};interactions=set();owner=0;model=0;durations={};unknown_duration=0;local_evidence=0;external_evidence=0
    for e in events:
        b.fields(e,"event_id attempt_id group primary_category actor role parent_event_id source_ref local_evidence_path evidence_sha256 observed_bytes content_sha256 repeat_of duration_ms model_interaction_id uncertainty")
        b.require(b.token(e["event_id"]) and e["event_id"] not in seen and b.token(e["attempt_id"]) and type(e["actor"])is str and bool(e["actor"]) and e["role"] in ("MODEL","OWNER","DELEGATED_MODEL","FACILITATOR","NATIVE_TOOL","REVIEWER","ENGINEER"),"EVENT_ID_OR_ACTOR_INVALID")
        group=e["group"];cat=e["primary_category"]
        b.require(group in C and cat in C[group],"INVALID_PRIMARY_CLASSIFICATION")
        b.require(e["parent_event_id"] is None or e["parent_event_id"] in seen,"PARENT_EVENT_MISSING")
        b.require(type(e["source_ref"])is str and bool(e["source_ref"]) and (e["uncertainty"] is None or type(e["uncertainty"])is str),"EVIDENCE_REFERENCE_MISSING")
        if e["local_evidence_path"] is not None:
            b.require(evidence_root is not None and b.hexval(e["evidence_sha256"]),"LOCAL_EVIDENCE_UNBOUND")
            p=b.owned(pathlib.Path(evidence_root)/b.relpath(e["local_evidence_path"]),pathlib.Path(evidence_root));b.require(b.fileid(p)["sha256"]==e["evidence_sha256"],"LOCAL_EVIDENCE_IDENTITY")
            local_evidence+=1
        else:
            b.require(e["evidence_sha256"] is None or b.hexval(e["evidence_sha256"]),"EVIDENCE_HASH_INVALID");external_evidence+=1
        b.require(e["observed_bytes"] is None or type(e["observed_bytes"])is int and e["observed_bytes"]>=0,"BYTE_COUNT_INVALID")
        b.require(e["duration_ms"] is None or type(e["duration_ms"])is int and e["duration_ms"]>=0,"DURATION_INVALID")
        if group=="context_communication":
            if cat=="repeated_retrieval":
                prior=seen.get(e["repeat_of"]);b.require(prior is not None and prior["group"]==group and b.hexval(e["content_sha256"]) and prior["content_sha256"]==e["content_sha256"] and prior["observed_bytes"]==e["observed_bytes"],"REPEAT_IDENTITY_INVALID")
            else:b.require(e["repeat_of"] is None,"UNCLASSIFIED_REPEAT")
            if e["observed_bytes"] is None:
                b.require(bool(e["uncertainty"]),"UNKNOWN_TRANSFER_UNEXPLAINED");unknown_transfers+=1
            else:
                b.require(b.hexval(e["content_sha256"]),"CONTENT_IDENTITY_MISSING")
                observed_transfer_bytes+=e["observed_bytes"]
                if e["content_sha256"] in unique_content:b.require(unique_content[e["content_sha256"]]==e["observed_bytes"],"CONTENT_BYTE_CONFLICT")
                unique_content[e["content_sha256"]]=e["observed_bytes"]
        else:b.require(e["repeat_of"] is None,"NON_TRANSFER_REPEAT")
        if group=="model_dependent_work":
            b.require(e["role"] in ("MODEL","DELEGATED_MODEL","FACILITATOR","REVIEWER","ENGINEER"),"MODEL_ROLE_INVALID")
            model+=1
        if group=="owner_intervention":
            b.require(e["role"]=="OWNER","OWNER_ROLE_INVALID");owner+=1
        if e["model_interaction_id"] is not None:
            b.require(b.token(e["model_interaction_id"]),"INTERACTION_ID_INVALID");interactions.add(e["model_interaction_id"])
        if group=="deterministic_execution" and cat.endswith("_seconds"):
            if e["duration_ms"] is None:
                b.require(bool(e["uncertainty"]),"UNKNOWN_DURATION_UNEXPLAINED");unknown_duration+=1
            else:
                # Exclusive declared primary phase. Child timings with ancestor
                # duration in same attempt held to avoid outer+inner sum.
                ancestors=[];p=e["parent_event_id"]
                while p is not None:ancestors.append(seen[p]);p=seen[p]["parent_event_id"]
                b.require(not any(a["group"]==group and a["primary_category"].endswith("_seconds") and a["duration_ms"] is not None for a in ancestors),"NESTED_DURATION_DOUBLE_COUNT")
                durations[cat]=durations.get(cat,0)+e["duration_ms"]
        totals[group+"/"+cat]=totals.get(group+"/"+cat,0)+1
        seen[e["event_id"]]=e
    return {"event_count":len(seen),"counts_by_primary":dict(sorted(totals.items())),"model_dependent_episodes":model,"distinct_observed_model_interaction_ids":len(interactions),"owner_actions":owner,"observed_transferred_bytes":observed_transfer_bytes,"unique_observed_content_bytes":sum(unique_content.values()),"unknown_transfer_events":unknown_transfers,"observed_serial_primary_duration_ms":durations,"unknown_duration_events":unknown_duration,"local_refs_verified":local_evidence,"external_refs_not_independently_resolved":external_evidence,"ACTUAL_INFERENCE_EXPENDITURE":"UNKNOWN","note":"No aggregate work equivalence or savings. Parallel/outer timing, one-time engineering, reviewer/facilitator and recurring maintenance remain separate primary records. Sources/actors supplied as actual observations, not inferred."}
def main():
    a=argparse.ArgumentParser();a.add_argument("--events",required=True);a.add_argument("--expected-sha256",required=True);a.add_argument("--evidence-root");p=a.parse_args()
    try:
        raw=pathlib.Path(p.events).read_bytes();b.require(b.sha(raw)==p.expected_sha256,"EVENT_RECORD_PIN_MISMATCH")
        print(b.canon(validate_and_project(b.load_bytes(raw),p.evidence_root)).decode(),end="");return 0
    except b.Stop as ex:print(b.canon({"status":"BLOCKED","reason":ex.code}).decode(),end="");return 20
if __name__=="__main__":raise SystemExit(main())
