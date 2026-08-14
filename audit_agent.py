#!/usr/bin/env python3
"""
CIS Audit Agent - Automated Linux Hardening and Remediation Planner.
Audits hosts against CIS Benchmark rules and generates copy-paste remediation plans.
"""

import os
import sys
import json
import argparse
from datetime import datetime, timezone
from typing import Dict

from cis_audit import __version__, __allowlist_version__
from cis_audit.models import (
    CommandResult, Finding, SummaryStats, AuditMetadata, AuditReport
)
from cis_audit.allowlist import COMMAND_ALLOWLIST
from cis_audit.transport import BaseTransport, LocalTransport, DockerExecTransport, SSHTransport
from cis_audit.rule_engine import CISRuleEngine
from cis_audit.prioritizer import Prioritizer
from cis_audit.reporters import render_terminal, render_json, render_markdown
from cis_audit.diff import compute_audit_diff, render_diff_terminal


def run_audit(transport: BaseTransport, target_name: str, transport_type: str, use_llm: bool = True) -> AuditReport:
    """Executes the full audit pipeline against the given transport."""
    # 1. Execute all allowlisted commands
    raw_outputs: Dict[str, CommandResult] = {}
    for cmd_key, spec in COMMAND_ALLOWLIST.items():
        res = transport.run_command(spec["exec"], timeout=spec["timeout_sec"])
        # If command was not found (code 127) and a fallback is configured, execute fallback
        if res.exit_code == 127 and "fallback_exec" in spec:
            fallback_res = transport.run_command(spec["fallback_exec"], timeout=spec["timeout_sec"])
            if fallback_res.exit_code != 127:
                res = fallback_res
        raw_outputs[cmd_key] = res

    # 2. Evaluate all 10 rules deterministically
    findings = CISRuleEngine.evaluate_all(raw_outputs)

    # 3. Prioritize failed findings into actionable fix items
    fix_list = Prioritizer.prioritize_findings(findings, target_name=target_name, use_llm=use_llm)

    # 4. Compute statistics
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

    metadata = AuditMetadata(
        agent_version=__version__,
        target_host=target_name,
        transport=transport_type,
        timestamp=datetime.now(timezone.utc).isoformat(),
        allowlist_version=__allowlist_version__
    )

    return AuditReport(
        audit_metadata=metadata,
        summary=summary,
        evaluation_results=findings,
        prioritized_fix_list=fix_list
    )


def main():
    parser = argparse.ArgumentParser(
        description="CIS Audit Agent - Evaluates Linux hosts against CIS rules and outputs grounded remediation plans."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--target", help="Remote SSH target hostname or IP address.")
    group.add_argument("--docker", help="Local Docker container name or ID.")
    group.add_argument("--local", action="store_true", help="Audit the local host (for container/test environments).")
    group.add_argument("--diff", nargs=2, metavar=("BASELINE_JSON", "CURRENT_JSON"), help="Diff two prior audit JSON reports.")

    # SSH Connection parameters
    parser.add_argument("--user", default="root", help="SSH username (default: root).")
    parser.add_argument("--key", help="Path to private SSH key.")
    parser.add_argument("--password", help="SSH password (optional; prefer key or env var SSH_PASSWORD).")
    parser.add_argument("--port", type=int, default=22, help="SSH port (default: 22).")

    # Output parameters
    parser.add_argument("--format", choices=["terminal", "json", "md"], default="terminal", help="Output format.")
    parser.add_argument("--output", help="Path to save output report file.")
    parser.add_argument("--no-llm", action="store_true", help="Disable LLM calls and force pure deterministic engine.")

    args = parser.parse_args()

    # Differential Mode
    if args.diff:
        try:
            with open(args.diff[0], "r") as f1, open(args.diff[1], "r") as f2:
                r1, r2 = json.load(f1), json.load(f2)
            diff_data = compute_audit_diff(r1, r2)
            render_diff_terminal(diff_data)
            if args.output:
                with open(args.output, "w") as out_f:
                    json.dump(diff_data, out_f, indent=2)
                print(f"[+] Differential report saved to {args.output}")
            sys.exit(0)
        except Exception as e:
            sys.stderr.write(f"[-] Error executing report diff: {e}\n")
            sys.exit(1)

    # Initialize Transport
    transport: BaseTransport
    if args.docker:
        transport = DockerExecTransport(args.docker)
        target_name = f"docker://{args.docker}"
        transport_type = "docker_exec"
    elif args.local:
        transport = LocalTransport()
        target_name = "localhost (local)"
        transport_type = "local"
    else:
        pwd = args.password or os.getenv("SSH_PASSWORD")
        transport = SSHTransport(
            host=args.target,
            user=args.user,
            key_path=args.key,
            password=pwd,
            port=args.port
        )
        target_name = f"ssh://{args.user}@{args.target}:{args.port}"
        transport_type = "ssh"

    try:
        use_llm = not args.no_llm
        report = run_audit(transport, target_name=target_name, transport_type=transport_type, use_llm=use_llm)
    finally:
        transport.close()

    # Render & Export
    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "md":
        rendered = render_markdown(report)
    else:
        render_terminal(report)
        rendered = None

    if args.output:
        out_content = rendered if rendered else render_json(report)
        with open(args.output, "w") as out_f:
            out_f.write(out_content)
        print(f"[+] Report successfully exported to {args.output}")
    elif rendered:
        print(rendered)


if __name__ == "__main__":
    main()
