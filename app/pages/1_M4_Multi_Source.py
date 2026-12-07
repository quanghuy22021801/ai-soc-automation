"""Streamlit companion page for SOC V3 M4 cross-source cases. Works beside existing app/workbench.py."""
from pathlib import Path
import sys
import json
import sqlite3
from datetime import datetime, timezone

import streamlit as st

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(APP))
from m4_engine import DEFAULT_DB, DEFAULT_CONFIG, build_payload, load_profiles, load_settings, open_db, ts, now

st.set_page_config(page_title="SOC V3 | Multi-Source Evidence",layout="wide")
st.title("SOC V3 · Multi-source Investigation")
st.caption("M4 correlation overlay on existing M1 evidence; raw evidence verified with SHA-256. Human approval required.")

st.sidebar.text("Data source: local SQLite")
db=st.sidebar.text_input("SQLite",str(DEFAULT_DB))
try:
    with open_db(db,writable=False) as conn:
        cases=[dict(x) for x in conn.execute("SELECT * FROM m4_cases ORDER BY anchor_utc DESC LIMIT 50")]
except (ValueError,sqlite3.Error) as e:
    st.warning(f"M4 database unavailable. Run m4_engine.py run first. {e}")
    st.stop()

if not cases:
    st.info("No multi-source cases yet. Run M4 correlation using M1 alerts.")
    st.stop()

lookup={r["case_id"]:r for r in cases}
chosen=st.selectbox("Correlated case",list(lookup),format_func=lambda x:f"{lookup[x]['profile']} | {lookup[x]['anchor_utc']} | {x}")
case=lookup[chosen]
left,mid,right=st.columns(3)
left.metric("Correlation",case["state"])
mid.metric("Linked evidence",case["evidence_count"])
right.metric("Original agent",case["agent_id"])
st.caption(f"Case {chosen} · Fingerprint {case['evidence_hash']}")

try:
    with open_db(db) as conn:
        payload,mapping,_=build_payload(conn,chosen,load_profiles(DEFAULT_CONFIG),load_settings())
        actions=[dict(r) for r in conn.execute("SELECT id,action,target,status,rationale,suggested_steps,analyst,decided_at_utc FROM m4_response_actions WHERE case_id=? ORDER BY id",(chosen,))]
        assets=[dict(r) for r in conn.execute("SELECT kind,filename,sha256,imported_at_utc FROM m4_artifacts WHERE case_id=? ORDER BY id",(chosen,))]
        assessments=[dict(r) for r in conn.execute("SELECT * FROM m4_assessments WHERE case_id=? ORDER BY id DESC",(chosen,))]
except (ValueError,sqlite3.Error) as e:
    st.error(f"Evidence verification failed: {e}")
    st.stop()

st.subheader("Correlated timeline")
for e in payload["evidence"]:
    with st.expander(f"{e['ref']} · {e['timestamp_utc']} · {e['role']} · Wazuh {e['rule_id']}"):
        st.json({"source":mapping[e["ref"]],"event":e["observed_fields"],"wazuh_time":e["wazuh_timestamp_utc"]})
        if e.get("untrusted_fields"):
            st.caption("Attacker-controlled fields (shown as data, isolated from the AI instructions):")
            st.json(e["untrusted_fields"])

st.subheader("MITRE ATT&CK and enrichment")
st.write(", ".join(f"{t['id']} {t['name']} (rules {', '.join(t['rules'])})" for t in payload.get("mitre_attack",[])) or "No technique mapped")
if payload.get("data_handling",{}).get("instruction_like_refs"):
    st.warning("Possible prompt injection in evidence: "+", ".join(payload["data_handling"]["instruction_like_refs"]))
st.json(payload.get("enrichment",{}))

st.subheader("Response suggestions (analyst approval required, never auto-run)")
if actions:
    st.dataframe(actions,use_container_width=True)
    st.caption("Approve/reject: python app/m4_response.py decide --id N --decision approved --analyst NAME --note ...")
else:
    st.info("No response suggestion for this case.")

st.subheader("Forensic artifacts")
if assets:
    st.dataframe(assets,use_container_width=True)
    st.caption("Only file identity and hash are registered; a hash does not mean the PCAP content has been decoded.")
else:
    st.info("No PCAP / forensic artifact attached. Use app/m4_engine.py attach --case ... --path ...")

st.subheader("Groq AI assessments")
if not assessments:
    st.info("No assessment yet. The orchestrator waits for evidence stability before calling Groq.")
else:
    opt=st.selectbox("Assessment",[r["id"] for r in assessments],format_func=lambda x:f"Assessment #{x}")
    a=next(r for r in assessments if r["id"]==opt)
    output=json.loads(a["output_json"])
    st.write(f"**Classification:** {output['classification']}  ·  **Model:** {a['model']}")
    st.write(output["summary"])
    for item in output["observations"]:
        st.markdown(f"**{', '.join(item['evidence_refs'])}:** {item['finding']}")
    with st.expander("Limitations and next checks"):
        for line in output["limitations"]:st.write("Limit: "+line)
        for line in output["next_checks"]:st.write("Check: "+line)
    with open_db(db) as conn:
        reviews=[dict(x) for x in conn.execute("SELECT reviewed_at_utc,analyst,decision,note FROM m4_reviews WHERE assessment_id=? ORDER BY id",(opt,))]
    st.caption(f"Evidence hash for this assessment: {a['evidence_hash']}")
    if reviews:st.dataframe(reviews,use_container_width=True)
    with st.form("review"):
        analyst=st.text_input("Analyst")
        decision=st.radio("Decision",["accepted","rejected"],horizontal=True)
        note=st.text_area("Review justification")
        submitted=st.form_submit_button("Record analyst review")
    if submitted:
        if not analyst.strip() or not note.strip():
            st.error("Analyst and justification are required")
        else:
            with open_db(db,writable=True) as conn:
                with conn:
                    conn.execute("INSERT INTO m4_reviews(assessment_id,reviewed_at_utc,analyst,decision,note) VALUES(?,?,?,?,?)",
                        (opt,ts(now()),analyst.strip(),decision,note.strip()))
            st.success("Review recorded. No containment action was executed.")
            st.rerun()
