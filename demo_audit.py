#!/usr/bin/env python3
"""
CIS Audit Agent - End-to-End Simulation & Demo Script.
Demonstrates:
  1. Auditing a misconfigured Linux host.
  2. Generating prioritized, copy-paste-ready remediation plans.
  3. Exporting JSON & Markdown reports.
  4. Simulating remediation & running differential re-audit mode (--diff).
"""

import json
from cis_audit.models import CommandResult, SummaryStats, AuditMetadata, AuditReport
from cis_audit.rule_engine import CISRuleEngine
from cis_audit.prioritizer import Prioritizer
from cis_audit.reporters import render_terminal, render_markdown
from cis_audit.diff import compute_audit_diff, render_diff_terminal

def main():
    print("\n" + "="*72)
    print(" >>> STEP 1: INITIAL AUDIT RUN (MISCONFIGURED LINUX HOST) <<<")
    print("="*72)

    # Simulated raw outputs from a real misconfigured Linux server
    t1_outputs = {
        "CMD_SSH_CONFIG": CommandResult("CMD_01", "sshd -T", "permitrootlogin yes\npasswordauthentication yes\nport 22", "", 0),
        "CMD_PASSWD_PERMS": CommandResult("CMD_02", "stat -c \"%a %u %g %n\" /etc/passwd", "777 0 0 /etc/passwd\n", "", 0),
        "CMD_SHADOW_PERMS": CommandResult("CMD_03", "stat -c \"%a %u %g %n\" /etc/shadow", "666 0 0 /etc/shadow\n", "", 0),
        "CMD_EMPTY_PASSWD": CommandResult("CMD_04", "awk ...", "guestuser\n", "", 0),
        "CMD_SUDOERS_NOPASSWD": CommandResult("CMD_05", "grep ...", "/etc/sudoers:25:ALL ALL=(ALL) NOPASSWD: ALL\n", "", 0),
        "CMD_FIREWALL_STATUS": CommandResult("CMD_06", "ufw status", "Status: inactive\n", "", 0),
        "CMD_LISTENING_PORTS": CommandResult("CMD_07", "ss -tuln", "tcp LISTEN 0.0.0.0:22\n", "", 0),
        "CMD_LOGIN_DEFS": CommandResult("CMD_08", "grep ...", "PASS_MAX_DAYS 99999\n", "", 0),
        "CMD_WORLD_WRITABLE": CommandResult("CMD_09", "find ...", "-rwxrwxrwx 1 root root /etc/insecure_config.conf\n", "", 0),
        "CMD_AUTO_UPDATES": CommandResult("CMD_10", "cat ...", "", "File not found", 1)
    }

    findings_t1 = CISRuleEngine.evaluate_all(t1_outputs)
    fixes_t1 = Prioritizer.prioritize_findings(findings_t1, target_name="prod-bastion-01", use_llm=False)

    report_t1 = AuditReport(
        audit_metadata=AuditMetadata(
            agent_version="1.0.0",
            target_host="ssh://ubuntu@prod-bastion-01:22",
            transport="ssh",
            timestamp="2026-08-14T10:00:00Z",
            allowlist_version="1.0.0"
        ),
        summary=SummaryStats(
            total_rules=len(findings_t1),
            passed=sum(1 for f in findings_t1 if f.status == "PASS"),
            failed=sum(1 for f in findings_t1 if f.status == "FAIL"),
            unknown=sum(1 for f in findings_t1 if f.status == "UNKNOWN"),
            critical_failures=sum(1 for f in findings_t1 if f.status == "FAIL" and f.severity_hint == "CRITICAL"),
            high_failures=sum(1 for f in findings_t1 if f.status == "FAIL" and f.severity_hint == "HIGH")
        ),
        evaluation_results=findings_t1,
        prioritized_fix_list=fixes_t1
    )

    # Render Initial Audit
    render_terminal(report_t1)

    # Save baseline report
    with open("baseline_report.json", "w") as f:
        json.dump(report_t1.to_dict(), f, indent=2)
    print("[+] Baseline report saved to 'baseline_report.json'")

    print("\n" + "="*72)
    print(" >>> STEP 2: SIMULATING HUMAN REMEDIATION EXECUTION <<<")
    print("="*72)
    print("Applying fixes for: SSH Root Login, Shadow Perms, Empty Passwords, and Firewall...")

    # Simulated post-remediation outputs (Remediated top 4 critical vulnerabilities)
    t2_outputs = {
        "CMD_SSH_CONFIG": CommandResult("CMD_01", "sshd -T", "permitrootlogin no\npasswordauthentication yes\nport 22", "", 0),
        "CMD_PASSWD_PERMS": CommandResult("CMD_02", "stat -c \"%a %u %g %n\" /etc/passwd", "644 0 0 /etc/passwd\n", "", 0),
        "CMD_SHADOW_PERMS": CommandResult("CMD_03", "stat -c \"%a %u %g %n\" /etc/shadow", "640 0 42 /etc/shadow\n", "", 0),
        "CMD_EMPTY_PASSWD": CommandResult("CMD_04", "awk ...", "", "", 0),
        "CMD_SUDOERS_NOPASSWD": CommandResult("CMD_05", "grep ...", "/etc/sudoers:25:ALL ALL=(ALL) NOPASSWD: ALL\n", "", 0),
        "CMD_FIREWALL_STATUS": CommandResult("CMD_06", "ufw status", "Status: active\n", "", 0),
        "CMD_LISTENING_PORTS": CommandResult("CMD_07", "ss -tuln", "tcp LISTEN 0.0.0.0:22\n", "", 0),
        "CMD_LOGIN_DEFS": CommandResult("CMD_08", "grep ...", "PASS_MAX_DAYS 99999\n", "", 0),
        "CMD_WORLD_WRITABLE": CommandResult("CMD_09", "find ...", "-rwxrwxrwx 1 root root /etc/insecure_config.conf\n", "", 0),
        "CMD_AUTO_UPDATES": CommandResult("CMD_10", "cat ...", "", "File not found", 1)
    }

    findings_t2 = CISRuleEngine.evaluate_all(t2_outputs)
    fixes_t2 = Prioritizer.prioritize_findings(findings_t2, target_name="prod-bastion-01", use_llm=False)

    report_t2 = AuditReport(
        audit_metadata=AuditMetadata(
            agent_version="1.0.0",
            target_host="ssh://ubuntu@prod-bastion-01:22",
            transport="ssh",
            timestamp="2026-08-14T10:30:00Z",
            allowlist_version="1.0.0"
        ),
        summary=SummaryStats(
            total_rules=len(findings_t2),
            passed=sum(1 for f in findings_t2 if f.status == "PASS"),
            failed=sum(1 for f in findings_t2 if f.status == "FAIL"),
            unknown=sum(1 for f in findings_t2 if f.status == "UNKNOWN"),
            critical_failures=sum(1 for f in findings_t2 if f.status == "FAIL" and f.severity_hint == "CRITICAL"),
            high_failures=sum(1 for f in findings_t2 if f.status == "FAIL" and f.severity_hint == "HIGH")
        ),
        evaluation_results=findings_t2,
        prioritized_fix_list=fixes_t2
    )

    with open("current_report.json", "w") as f:
        json.dump(report_t2.to_dict(), f, indent=2)
    print("[+] Current post-fix report saved to 'current_report.json'")

    print("\n" + "="*72)
    print(" >>> STEP 3: RUNNING DIFFERENTIAL RE-AUDIT ANALYSIS (--diff) <<<")
    print("="*72)
    diff_data = compute_audit_diff(report_t1.to_dict(), report_t2.to_dict())
    render_diff_terminal(diff_data)

if __name__ == "__main__":
    main()
