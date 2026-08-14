#!/usr/bin/env python3
"""
CIS Audit Agent - 1,000 Demo Reports & Fleet Dataset Generator.
Generates 1,000 realistic, structured Linux CIS compliance reports simulating
an enterprise multi-cloud fleet (Web, DB, Kubernetes, Bastion, Auth, Microservices).
"""

import os
import sys
import json
import random
from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any

# Ensure project root is on sys.path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from cis_audit import __version__, __allowlist_version__
from cis_audit.models import CommandResult, Finding, FixItem, SummaryStats, AuditMetadata, AuditReport
from cis_audit.rule_engine import CISRuleEngine
from cis_audit.prioritizer import Prioritizer

REPORTS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

ENVIRONMENTS = [
    ("prod-us-east", "ssh://ubuntu@"),
    ("prod-eu-west", "ssh://admin@"),
    ("prod-ap-south", "ssh://ubuntu@"),
    ("k8s-cluster-prod", "docker://"),
    ("k8s-cluster-staging", "docker://"),
    ("fintech-pci-zone", "ssh://root@"),
    ("staging-env", "ssh://devops@"),
    ("dev-sandbox", "ssh://developer@"),
    ("cloud-aws-vpc", "ssh://ec2-user@"),
    ("cloud-gcp-vpc", "ssh://cloud-user@")
]

ROLES = [
    ("bastion", 50),
    ("api-gateway", 120),
    ("web-frontend", 150),
    ("auth-vault", 40),
    ("db-postgres", 90),
    ("db-mysql", 60),
    ("redis-cache", 70),
    ("worker-celery", 130),
    ("k8s-worker", 180),
    ("ci-runner", 80),
    ("logging-elk", 30)
]

def generate_host_list(count: int = 1000) -> List[Dict[str, str]]:
    hosts = []
    idx = 1
    while len(hosts) < count:
        env, prefix = random.choice(ENVIRONMENTS)
        role, _ = random.choice(ROLES)
        host_num = f"{random.randint(1, 999):03d}"
        hostname = f"{role}-{host_num}.{env}.internal"
        target_name = f"{prefix}{hostname}:22" if "ssh" in prefix else f"{prefix}{role}-{host_num}"
        hosts.append({
            "hostname": hostname,
            "target_name": target_name,
            "transport": "docker" if "docker" in prefix else "ssh",
            "environment": env,
            "role": role
        })
        idx += 1
    return hosts[:count]


def generate_single_report(host_info: Dict[str, str], index: int, base_time: datetime) -> AuditReport:
    # Randomize profile: 0 = Hardened (80-100%), 1 = Staging/Moderate (40-70%), 2 = Vulnerable (10-30%), 3 = Broken/Alpine (Degraded)
    rand_profile = random.random()
    if rand_profile < 0.35:
        profile = "hardened"
    elif rand_profile < 0.75:
        profile = "moderate"
    elif rand_profile < 0.95:
        profile = "vulnerable"
    else:
        profile = "broken"

    # Simulated raw command outputs based on profile probabilities
    def maybe_pass(pass_rate: float, pass_val: str, fail_val: str) -> str:
        return pass_val if random.random() < pass_rate else fail_val

    if profile == "hardened":
        p_rate = 0.95
    elif profile == "moderate":
        p_rate = 0.60
    elif profile == "vulnerable":
        p_rate = 0.15
    else: # broken / alpine
        p_rate = 0.30

    # Command outputs
    ssh_out = "permitrootlogin no\npasswordauthentication no\nport 22" if random.random() < p_rate else "permitrootlogin yes\npasswordauthentication yes\nport 22"
    passwd_out = "644 0 0 /etc/passwd\n" if random.random() < p_rate else "777 0 0 /etc/passwd\n"
    shadow_out = "640 0 42 /etc/shadow\n" if random.random() < p_rate else "666 0 0 /etc/shadow\n"
    empty_pwd_out = "" if random.random() < p_rate else f"guestuser_{random.randint(1, 99)}\n"
    sudoers_out = "" if random.random() < p_rate else f"/etc/sudoers:{random.randint(15, 45)}:ALL ALL=(ALL) NOPASSWD: ALL\n"
    
    if profile == "broken":
        ufw_out = ""
        ufw_code = 127
        ufw_err = "ufw: command not found"
    else:
        ufw_out = "Status: active\n" if random.random() < p_rate else "Status: inactive\n"
        ufw_code = 0
        ufw_err = ""

    login_defs_out = "PASS_MAX_DAYS 90\n" if random.random() < p_rate else f"PASS_MAX_DAYS {random.choice([99999, 180, 365])}\n"
    world_writable_out = "" if random.random() < p_rate else f"-rwxrwxrwx 1 root root /etc/insecure_app_{random.randint(1, 50)}.conf\n"
    
    if random.random() < p_rate:
        auto_updates_out = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
        auto_updates_code = 0
        auto_updates_err = ""
    else:
        auto_updates_out = ""
        auto_updates_code = 1
        auto_updates_err = "File not found"

    raw_outputs = {
        "CMD_SSH_CONFIG": CommandResult("CMD_01", "sshd -T", ssh_out, "", 0),
        "CMD_PASSWD_PERMS": CommandResult("CMD_02", "stat -c \"%a %u %g %n\" /etc/passwd", passwd_out, "", 0),
        "CMD_SHADOW_PERMS": CommandResult("CMD_03", "stat -c \"%a %u %g %n\" /etc/shadow", shadow_out, "", 0),
        "CMD_EMPTY_PASSWD": CommandResult("CMD_04", "awk ...", empty_pwd_out, "", 0),
        "CMD_SUDOERS_NOPASSWD": CommandResult("CMD_05", "grep ...", sudoers_out, "", 0),
        "CMD_FIREWALL_STATUS": CommandResult("CMD_06", "ufw status", ufw_out, ufw_err, ufw_code),
        "CMD_LISTENING_PORTS": CommandResult("CMD_07", "ss -tuln", "tcp LISTEN 0.0.0.0:22\n", "", 0),
        "CMD_LOGIN_DEFS": CommandResult("CMD_08", "grep ...", login_defs_out, "", 0),
        "CMD_WORLD_WRITABLE": CommandResult("CMD_09", "find ...", world_writable_out, "", 0),
        "CMD_AUTO_UPDATES": CommandResult("CMD_10", "cat ...", auto_updates_out, auto_updates_err, auto_updates_code)
    }

    findings = CISRuleEngine.evaluate_all(raw_outputs)
    fixes = Prioritizer.prioritize_findings(findings, target_name=host_info["target_name"], use_llm=False)

    passed = sum(1 for f in findings if f.status == "PASS")
    failed = sum(1 for f in findings if f.status == "FAIL")
    unknown = sum(1 for f in findings if f.status == "UNKNOWN")
    crit = sum(1 for f in findings if f.status == "FAIL" and f.severity_hint == "CRITICAL")
    high = sum(1 for f in findings if f.status == "FAIL" and f.severity_hint == "HIGH")
    med = sum(1 for f in findings if f.status == "FAIL" and f.severity_hint == "MEDIUM")
    low = sum(1 for f in findings if f.status == "FAIL" and f.severity_hint == "LOW")

    summary = SummaryStats(
        total_rules=len(findings),
        passed=passed,
        failed=failed,
        unknown=unknown,
        critical_failures=crit,
        high_failures=high,
        medium_failures=med,
        low_failures=low
    )

    # Spread timestamps over last 30 days
    report_time = base_time - timedelta(minutes=random.randint(5, 43200))

    metadata = AuditMetadata(
        agent_version=__version__,
        target_host=host_info["target_name"],
        transport=host_info["transport"],
        timestamp=report_time.isoformat(),
        allowlist_version=__allowlist_version__
    )

    return AuditReport(
        audit_metadata=metadata,
        summary=summary,
        evaluation_results=findings,
        prioritized_fix_list=fixes
    )


def main():
    print(f"[*] Starting enterprise fleet dataset generation (1,000 Audit Reports)...")
    base_time = datetime.now(timezone.utc)
    hosts = generate_host_list(1000)

    reports_summary_list = []
    total_passed_rules = 0
    total_failed_rules = 0
    total_critical_vulns = 0

    consolidated_file = os.path.join(os.path.dirname(REPORTS_DIR), "demo_data_1000.json")

    for i, host in enumerate(hosts):
        report = generate_single_report(host, i + 1, base_time)
        report_dict = report.to_dict()
        
        # Add host taxonomy
        report_dict["fleet_metadata"] = {
            "node_id": f"NODE-{i+1:04d}",
            "hostname": host["hostname"],
            "environment": host["environment"],
            "role": host["role"],
            "compliance_score_pct": round((report.summary.passed / report.summary.total_rules) * 100)
        }

        safe_name = f"report_node_{i+1:04d}_{host['role']}.json"
        report_dict["report_filename"] = safe_name
        
        # Save individual JSON report file in reports/
        with open(os.path.join(REPORTS_DIR, safe_name), "w") as f:
            json.dump(report_dict, f, indent=2)

        reports_summary_list.append({
            "node_id": report_dict["fleet_metadata"]["node_id"],
            "hostname": host["hostname"],
            "target": host["target_name"],
            "environment": host["environment"],
            "role": host["role"],
            "score": report_dict["fleet_metadata"]["compliance_score_pct"],
            "passed": report.summary.passed,
            "failed": report.summary.failed,
            "critical": report.summary.critical_failures,
            "timestamp": report.audit_metadata.timestamp,
            "filename": safe_name
        })

        total_passed_rules += report.summary.passed
        total_failed_rules += report.summary.failed
        total_critical_vulns += report.summary.critical_failures

        if (i + 1) % 200 == 0:
            print(f"    [+] Generated {i+1}/1000 audit reports...")

    # Save consolidated fleet database
    fleet_dataset = {
        "dataset_name": "CIS Benchmark 1000-Node Enterprise Fleet Audit Dataset",
        "generated_at": base_time.isoformat(),
        "total_nodes": 1000,
        "fleet_summary": {
            "average_compliance_score": round((total_passed_rules / (total_passed_rules + total_failed_rules)) * 100, 1),
            "total_passed_evaluations": total_passed_rules,
            "total_failed_evaluations": total_failed_rules,
            "total_critical_vulnerabilities": total_critical_vulns,
            "hardened_nodes_count": sum(1 for r in reports_summary_list if r["score"] >= 80),
            "moderate_nodes_count": sum(1 for r in reports_summary_list if 50 <= r["score"] < 80),
            "high_risk_nodes_count": sum(1 for r in reports_summary_list if r["score"] < 50)
        },
        "reports": reports_summary_list
    }

    with open(consolidated_file, "w") as f:
        json.dump(fleet_dataset, f, indent=2)

    print(f"\n================================================================")
    print(f" [✓] SUCCESS: 1,000 CIS Audit Reports Generated!")
    print(f"================================================================")
    print(f" [*] Reports Directory:       {REPORTS_DIR} (1,000 JSON files)")
    print(f" [*] Consolidated Database:   {consolidated_file}")
    print(f" [*] Fleet Nodes Audited:     1,000 hosts across 10 cloud/staging environments")
    print(f" [*] Average Compliance:      {fleet_dataset['fleet_summary']['average_compliance_score']}%")
    print(f" [*] Critical Vulnerabilities: {total_critical_vulns} flagged")
    print(f"================================================================")


if __name__ == "__main__":
    main()
