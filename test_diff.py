"""Tests for differential audit report comparison engine."""

from cis_audit.diff import compute_audit_diff


def test_compute_audit_diff():
    report_a = {
        "audit_metadata": {"target_host": "server-1", "timestamp": "2026-08-14T10:00:00Z"},
        "evaluation_results": [
            {"rule_id": "CIS-5.2.10", "title": "SSH Root Login", "status": "FAIL", "evidence": "permitrootlogin yes"},
            {"rule_id": "CIS-6.1.3", "title": "Shadow Perms", "status": "FAIL", "evidence": "permissions: 666"},
            {"rule_id": "CIS-3.5.1", "title": "Firewall", "status": "PASS", "evidence": "Status: active"}
        ]
    }

    report_b = {
        "audit_metadata": {"target_host": "server-1", "timestamp": "2026-08-14T10:30:00Z"},
        "evaluation_results": [
            {"rule_id": "CIS-5.2.10", "title": "SSH Root Login", "status": "PASS", "evidence": "permitrootlogin no"},
            {"rule_id": "CIS-6.1.3", "title": "Shadow Perms", "status": "FAIL", "evidence": "permissions: 666"},
            {"rule_id": "CIS-3.5.1", "title": "Firewall", "status": "FAIL", "evidence": "Status: inactive"}
        ]
    }

    diff = compute_audit_diff(report_a, report_b)

    # CIS-5.2.10 changed from FAIL to PASS -> Remediated
    assert len(diff["remediated"]) == 1
    assert diff["remediated"][0]["rule_id"] == "CIS-5.2.10"

    # CIS-6.1.3 remained FAIL -> Persisting
    assert len(diff["persisting"]) == 1
    assert diff["persisting"][0]["rule_id"] == "CIS-6.1.3"

    # CIS-3.5.1 changed from PASS to FAIL -> Regression
    assert len(diff["regressions"]) == 1
    assert diff["regressions"][0]["rule_id"] == "CIS-3.5.1"
