"""Local Streamlit workbench for the M2 incident and M3 assessment database."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import streamlit as st

from ai_triage import get_assessment, incident_input, now, open_db

DEFAULT_DB = Path(__file__).resolve().parents[1] / "data" / "soc_m3_validation.sqlite3"
REVIEW_LABELS = {
    "accepted": "Đã chấp nhận",
    "rejected": "Đã từ chối",
    "pending": "Chờ duyệt AI",
    "unassessed": "Chưa có đánh giá AI",
}


def load_incidents(db):
    with closing(open_db(db, "ro")) as conn, conn:
        conn.execute("BEGIN")
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "m2_incidents" not in tables:
            raise ValueError("SQLite chưa có hồ sơ M2. Chọn đúng cơ sở dữ liệu của dự án.")
        if {"m3_assessments", "m3_reviews"} <= tables:
            rows = conn.execute("""
                SELECT i.*, CASE WHEN a.id IS NULL THEN 'unassessed'
                    ELSE COALESCE(r.decision, 'pending') END AS ai_review
                FROM m2_incidents i
                LEFT JOIN m3_assessments a ON a.id = (
                    SELECT MAX(a2.id) FROM m3_assessments a2
                    WHERE a2.incident_id = i.incident_id
                )
                LEFT JOIN m3_reviews r ON r.id = (
                    SELECT MAX(r2.id) FROM m3_reviews r2 WHERE r2.assessment_id = a.id
                )
                ORDER BY i.last_event_utc DESC, i.incident_id
            """)
        else:
            rows = conn.execute("""
                SELECT *, 'unassessed' AS ai_review FROM m2_incidents
                ORDER BY last_event_utc DESC, incident_id
            """)
        return [dict(row) for row in rows]


def load_assessments(conn, incident_id):
    tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "m3_assessments" not in tables:
        return []
    return [dict(row) for row in conn.execute(
        """SELECT id, created_at_utc, model FROM m3_assessments
           WHERE incident_id = ? ORDER BY id DESC""", (incident_id,),
    )]


def load_reviews(conn, assessment_id):
    return [dict(row) for row in conn.execute(
        """SELECT reviewed_at_utc, analyst, decision, note FROM m3_reviews
           WHERE assessment_id = ? ORDER BY id""", (assessment_id,),
    )]


def append_review(db, assessment_id, decision, analyst, note):
    if decision not in ("accepted", "rejected") or not analyst.strip() or not note.strip():
        raise ValueError("Chọn quyết định và nhập tên analyst cùng ghi chú.")
    with closing(open_db(db, "rw")) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        get_assessment(conn, assessment_id)
        conn.execute("""
            INSERT INTO m3_reviews (assessment_id, reviewed_at_utc, analyst, decision, note)
            VALUES (?, ?, ?, ?, ?)
        """, (assessment_id, now(), analyst.strip(), decision, note.strip()))


def make_report(incident, assessment, evidence, reviews, mapping_verified):
    report = [
        "# Hồ sơ điều tra SOC",
        "",
        f"- Incident: `{incident['incident_id']}`",
        f"- Nhóm: `{incident['case_group']}`",
        f"- Thời gian UTC: {incident['first_event_utc']} → {incident['last_event_utc']}",
        f"- Số sự kiện: {incident['event_count']}",
        f"- Ưu tiên M2: {incident['triage_band']} · {incident['risk_score']}/100",
        f"- Trạng thái hồ sơ M2: `{incident['review_status']}`",
    ]
    if evidence:
        report.extend(["", "## Timeline chứng cứ đã đối chiếu SHA-256", ""])
        for event in evidence:
            agent = event["agent_ref"] or "—"
            report.append(
                f"- {event['ref']} · {event['timestamp_utc']} · "
                f"Agent {agent} · Rule {event['rule_id']} · Level {event['rule_level']}"
            )
    else:
        report.extend(["", "Chứng cứ chưa được xác minh trong lần xem này."])
    report.extend(["", "## Đánh giá AI", ""])
    if assessment is None:
        report.append("Hồ sơ chưa có đánh giá AI.")
        return "\n".join(report) + "\n"

    result = json.loads(assessment["output_json"])
    report.extend([
        f"- Assessment: {assessment['id']}",
        f"- Model: `{assessment['model']}`",
        f"- Thời gian UTC: {assessment['created_at_utc']}",
        f"- Phân loại: `{result['classification']}`",
        "",
        result["summary"],
        "",
        "### Nhận định",
        "",
    ])
    if not mapping_verified:
        report.append("Ánh xạ chứng cứ của assessment chưa khớp với timeline hiện tại.")
        report.append("")
    for item in result["observations"]:
        report.append(f"- {item['finding']} · {', '.join(item['evidence_refs'])}")
    for title, field in (("Giới hạn", "limitations"), ("Kiểm tra tiếp", "next_checks")):
        report.extend(["", f"### {title}", ""])
        report.extend(f"- {item}" for item in result[field])
    report.extend(["", "## Lịch sử duyệt đánh giá", ""])
    report.extend(
        f"- {item['reviewed_at_utc']} · {item['analyst']} · "
        f"`{item['decision']}` · {item['note']}"
        for item in reviews
    )
    if not reviews:
        report.append("Đánh giá đang chờ analyst duyệt.")
    return "\n".join(report) + "\n"


def render_assessment(db, assessment, reviews, evidence_map):
    result = json.loads(assessment["output_json"])
    status = reviews[-1]["decision"] if reviews else "pending"
    left, center, right = st.columns(3)
    left.metric("Phân loại AI", result["classification"])
    center.metric("Quyết định gần nhất", REVIEW_LABELS[status])
    right.metric("Assessment", f"#{assessment['id']}")
    st.caption(f"{assessment['model']} · {assessment['created_at_utc']} · {assessment['prompt_version']}")
    st.subheader("Nhận định")
    st.text(result["summary"])
    for item in result["observations"]:
        st.text(f"{', '.join(item['evidence_refs'])} · {item['finding']}")
    left, right = st.columns(2)
    with left:
        st.subheader("Giới hạn")
        for item in result["limitations"]:
            st.text(item)
    with right:
        st.subheader("Kiểm tra tiếp")
        for item in result["next_checks"]:
            st.text(item)
    with st.expander("Ánh xạ chứng cứ của assessment"):
        st.json(evidence_map)
    st.subheader("Lịch sử duyệt")
    if reviews:
        st.dataframe(reviews, hide_index=True, use_container_width=True)
    else:
        st.info("Đánh giá đang chờ analyst duyệt.")
    with st.form(f"review_{db}_{assessment['id']}", clear_on_submit=True):
        analyst = st.text_input("Tên analyst")
        decision = st.selectbox(
            "Quyết định", ["accepted", "rejected"], index=None, format_func=REVIEW_LABELS.get,
        )
        note = st.text_area("Ghi chú về chứng cứ và kết luận")
        submitted = st.form_submit_button("Lưu quyết định", type="primary")
    if submitted:
        try:
            append_review(db, assessment["id"], decision, analyst, note)
        except (ValueError, sqlite3.Error) as exc:
            st.error(str(exc))
        else:
            st.session_state["saved_review"] = assessment["id"]
            st.rerun()


def main():
    st.set_page_config(page_title="SOC Analyst Workbench", page_icon="🛡️", layout="wide")
    st.title("SOC Analyst Workbench")
    if saved := st.session_state.pop("saved_review", None):
        st.success(f"Đã lưu quyết định cho assessment #{saved}.")
    db = Path(os.environ.get("SOC_WORKBENCH_DB", str(DEFAULT_DB))).expanduser().resolve()
    st.sidebar.header("Hồ sơ")
    st.sidebar.caption(f"SQLite · {db.name}")
    try:
        incidents = load_incidents(db)
    except (OSError, sqlite3.Error, ValueError) as exc:
        st.error(f"Không thể mở hồ sơ từ {db.name}. {exc}")
        return
    left, center, right = st.columns(3)
    left.metric("Incident", len(incidents))
    center.metric("Chờ analyst duyệt AI", sum(row["ai_review"] == "pending" for row in incidents))
    right.metric("Đã chấp nhận đánh giá AI", sum(row["ai_review"] == "accepted" for row in incidents))
    group = st.sidebar.selectbox("Nhóm case", sorted({row["case_group"] for row in incidents}), index=None)
    bands = st.sidebar.multiselect("Ưu tiên M2", ["CRITICAL", "HIGH", "MEDIUM", "LOW"])
    review_filter = st.sidebar.selectbox(
        "Trạng thái duyệt AI", list(REVIEW_LABELS), index=None, format_func=REVIEW_LABELS.get,
    )
    visible = [
        row for row in incidents
        if (group is None or row["case_group"] == group)
        and (not bands or row["triage_band"] in bands)
        and (review_filter is None or row["ai_review"] == review_filter)
    ]
    if not visible:
        st.info("Chưa có incident phù hợp.")
        return

    incident = st.selectbox(
        "Incident", visible, format_func=lambda row: f"{row['incident_id']} · {row['case_group']}",
    )
    st.caption(
        f"Ưu tiên M2 {incident['triage_band']} · {incident['risk_score']}/100 · "
        f"{incident['event_count']} sự kiện · {incident['review_status']}"
    )
    st.caption(f"UTC · {incident['first_event_utc']} → {incident['last_event_utc']}")
    evidence = []
    evidence_error = None
    try:
        with closing(open_db(db, "ro")) as conn, conn:
            conn.execute("BEGIN")
            try:
                payload, current_map = incident_input(conn, incident["incident_id"])
                evidence = payload["evidence"]
            except (ValueError, sqlite3.Error) as exc:
                evidence_error = str(exc)
                current_map = {}
            choices = load_assessments(conn, incident["incident_id"])
    except (OSError, sqlite3.Error, ValueError) as exc:
        st.error(str(exc))
        return
    timeline_tab, assessment_tab = st.tabs(["Timeline", "Đánh giá AI và review"])
    with timeline_tab:
        if evidence_error:
            st.warning(f"Chưa xác minh được chứng cứ. {evidence_error}")
        else:
            st.success(f"Đã đối chiếu SHA-256 cho {len(evidence)} chứng cứ.")
            st.dataframe(evidence, hide_index=True, use_container_width=True)

    assessment = None
    reviews = []
    mapping_verified = False
    with assessment_tab:
        if choices:
            by_id = {row["id"]: row for row in choices}
            assessment_id = st.selectbox(
                "Chọn assessment", list(by_id), key=f"assessment_{incident['incident_id']}",
                format_func=lambda key: f"#{key} · {by_id[key]['model']} · {by_id[key]['created_at_utc']}",
            )
            try:
                with closing(open_db(db, "ro")) as conn, conn:
                    conn.execute("BEGIN")
                    assessment = get_assessment(conn, assessment_id)
                    reviews = load_reviews(conn, assessment_id)
                assessment_map = json.loads(assessment["evidence_map_json"])
                mapping_verified = evidence_error is None and current_map == assessment_map
                if not mapping_verified:
                    st.warning("Chưa đối chiếu được ánh xạ chứng cứ của assessment với timeline hiện tại.")
                render_assessment(db, assessment, reviews, assessment_map)
            except (OSError, sqlite3.Error, ValueError) as exc:
                st.error(str(exc))
                return
        else:
            st.info("Chưa có assessment. Dùng M3.1 để tạo đánh giá AI cho incident này.")
    st.download_button(
        "Tải báo cáo Markdown", make_report(incident, assessment, evidence, reviews, mapping_verified),
        file_name=f"{incident['incident_id']}.md", mime="text/markdown",
    )


if __name__ == "__main__":
    main()
