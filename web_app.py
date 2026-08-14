#!/usr/bin/env python3
"""
CIS Audit Agent - Linux Web Dashboard & REST API Server.
Hosts a local or cloud Linux management web interface for running compliance audits,
inspecting verbatim command evidence, viewing prioritized remediation playbooks,
and computing differential re-audit comparisons.
"""

import os
import sys
import json
import socket
import argparse
import subprocess
from http.server import HTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from datetime import datetime, timezone
from typing import Dict, Any

from cis_audit import __version__, __allowlist_version__
from cis_audit.models import AuditReport, CommandResult
from cis_audit.allowlist import COMMAND_ALLOWLIST
from cis_audit.transport import BaseTransport, LocalTransport, DockerExecTransport, SSHTransport, SimulationTransport
from cis_audit.rule_engine import CISRuleEngine
from cis_audit.prioritizer import Prioritizer
from cis_audit.reporters import render_json, render_markdown
from cis_audit.diff import compute_audit_diff
from audit_agent import run_audit

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)


class CISWebHandler(SimpleHTTPRequestHandler):
    """HTTP Request Handler for CIS Audit Agent Web Dashboard & API."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STATIC_DIR, **kwargs)

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def _send_json(self, data: Any, status: int = 200):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, message: str, status: int = 400):
        self._send_json({"error": message, "status": "error"}, status=status)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        # API Endpoints
        if path == "/health":
            self._send_json({
                "status": "healthy",
                "version": __version__,
                "allowlist_version": __allowlist_version__,
                "timestamp": datetime.now(timezone.utc).isoformat()
            })
            return

        if path == "/api/targets":
            self._handle_get_targets()
            return

        if path == "/api/reports":
            self._handle_get_reports()
            return

        if path.startswith("/api/reports/"):
            report_name = os.path.basename(path.replace("/api/reports/", ""))
            self._handle_get_report_by_name(report_name)
            return

        if path == "/api/fleet-stats":
            self._handle_get_fleet_stats()
            return

        if path == "/api/fleet-nodes":
            params = parse_qs(parsed.query)
            clean_params = {k: v[0] for k, v in params.items()}
            self._handle_get_fleet_nodes(clean_params)
            return

        if path == "/api/audit-stream":
            params = parse_qs(parsed.query)
            clean_params = {k: v[0] for k, v in params.items()}
            self._handle_audit_stream(clean_params)
            return

        if path == "/api/sample-audit":
            self._handle_sample_audit()
            return

        if path == "/api/download-pdf" or path == "/CIS_Audit_Agent_Project_Report.pdf":
            self._handle_download_pdf()
            return

        # Static assets
        if path == "/" or path == "":
            self.path = "/index.html"
        return super().do_GET()

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        content_length = int(self.headers.get("Content-Length", 0))
        post_body = self.rfile.read(content_length) if content_length > 0 else b"{}"

        try:
            payload = json.loads(post_body.decode("utf-8")) if post_body else {}
        except Exception:
            self._send_error_json("Invalid JSON payload", 400)
            return

        if path == "/api/audit":
            self._handle_post_audit(payload)
            return

        if path == "/api/diff":
            self._handle_post_diff(payload)
            return

        if path == "/api/save-report":
            self._handle_save_report(payload)
            return

        self._send_error_json(f"Endpoint not found: {path}", 404)

    def _handle_get_targets(self):
        """Scans for local docker containers and predefined test targets."""
        docker_containers = []
        docker_available = False
        try:
            res = subprocess.run(
                ["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"],
                capture_output=True,
                text=True,
                timeout=3
            )
            if res.returncode == 0:
                docker_available = True
                if res.stdout.strip():
                    for line in res.stdout.strip().split("\n"):
                        parts = line.split("\t")
                        if len(parts) >= 3:
                            docker_containers.append({
                                "name": parts[0],
                                "image": parts[1],
                                "status": parts[2],
                                "ports": parts[3] if len(parts) > 3 else ""
                            })
        except Exception:
            docker_available = False

        predefined = [
            {
                "type": "simulation",
                "name": "simulation-misconfigured",
                "label": "Simulation: Vulnerable Host (9 CIS Violations)",
                "description": "Realistic Ubuntu benchmark run with root login, 777 passwd, 666 shadow, and empty passwords"
            },
            {
                "type": "simulation",
                "name": "simulation-clean",
                "label": "Simulation: Hardened Host (100% Compliant)",
                "description": "Realistic hardened Linux benchmark satisfying all 10 CIS benchmark controls"
            },
            {
                "type": "docker",
                "name": "target-misconfigured",
                "label": "Docker: Vulnerable Target (10 CIS Flaws)",
                "description": "Ubuntu 22.04 container configured with deliberate CIS benchmark violations"
            },
            {
                "type": "docker",
                "name": "target-clean",
                "label": "Docker: Hardened Target (100% Compliant)",
                "description": "Ubuntu 22.04 container hardened to pass all 10 CIS benchmark controls"
            },
            {
                "type": "docker",
                "name": "target-broken",
                "label": "Docker: Alpine Broken Target",
                "description": "Minimal Alpine Linux target for testing graceful degradation"
            },
            {
                "type": "ssh",
                "name": "ssh-misconfigured",
                "label": "SSH: Vulnerable Host (Port 2222)",
                "host": "localhost",
                "port": 2222,
                "user": "root"
            },
            {
                "type": "ssh",
                "name": "ssh-clean",
                "label": "SSH: Hardened Host (Port 2223)",
                "host": "localhost",
                "port": 2223,
                "user": "root"
            },
            {
                "type": "local",
                "name": "localhost",
                "label": "Local Host (Host Machine)",
                "description": "Audits the current operating system environment directly"
            }
        ]

        self._send_json({
            "docker_available": docker_available,
            "docker_running": docker_containers,
            "predefined_targets": predefined,
            "allowlist_rules_count": len(COMMAND_ALLOWLIST)
        })

    def _handle_post_audit(self, payload: Dict[str, Any]):
        """Executes live CIS audit against selected transport."""
        transport_type = payload.get("transport", "simulation")
        target = payload.get("target", "simulation-misconfigured")
        use_llm = payload.get("use_llm", False)

        transport: BaseTransport = None
        target_name = target

        try:
            if transport_type == "simulation" or target.startswith("simulation-"):
                mode = "clean" if "clean" in target or "hardened" in target else ("broken" if "broken" in target else "misconfigured")
                transport = SimulationTransport(mode=mode)
                target_name = f"simulation://{mode}-linux-host"
                transport_type = "simulation"
            elif transport_type == "docker":
                transport = DockerExecTransport(target)
                target_name = f"docker://{target}"
            elif transport_type == "ssh":
                host = payload.get("host", "127.0.0.1")
                port = int(payload.get("port", 22))
                user = payload.get("user", "root")
                password = payload.get("password") or os.getenv("SSH_PASSWORD")
                key_path = payload.get("key_path")
                transport = SSHTransport(
                    host=host,
                    user=user,
                    port=port,
                    key_path=key_path,
                    password=password
                )
                target_name = f"ssh://{user}@{host}:{port}"
            elif transport_type == "local":
                transport = LocalTransport()
                target_name = "localhost (local)"
            else:
                self._send_error_json(f"Unsupported transport type: {transport_type}", 400)
                return

            report = run_audit(transport, target_name=target_name, transport_type=transport_type, use_llm=use_llm)
            report_dict = report.to_dict()

            # Auto-save report to reports directory
            safe_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = target.replace("/", "_").replace(":", "_").replace("@", "_")
            report_filename = f"report_{safe_target}_{safe_ts}.json"
            filepath = os.path.join(REPORTS_DIR, report_filename)
            with open(filepath, "w") as f:
                json.dump(report_dict, f, indent=2)

            report_dict["report_filename"] = report_filename
            self._send_json(report_dict)

        except Exception as e:
            self._send_error_json(f"Audit execution failed: {str(e)}", 500)
        finally:
            if transport:
                transport.close()

    def _handle_audit_stream(self, params: Dict[str, Any]):
        """Streams real-time step-by-step audit execution events via Server-Sent Events (SSE)."""
        transport_type = params.get("transport", "simulation")
        target = params.get("target", "simulation-misconfigured")
        use_llm = params.get("use_llm", "false").lower() == "true"

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        def send_sse(event_type: str, data: dict):
            try:
                msg = f"event: {event_type}\ndata: {json.dumps(data)}\n\n".encode("utf-8")
                self.wfile.write(msg)
                self.wfile.flush()
            except Exception:
                pass

        transport: BaseTransport = None
        target_name = target

        try:
            # 1. Initialize Transport
            if transport_type == "simulation" or target.startswith("simulation-"):
                mode = "clean" if "clean" in target or "hardened" in target else ("broken" if "broken" in target else "misconfigured")
                transport = SimulationTransport(mode=mode)
                target_name = f"simulation://{mode}-linux-host"
                transport_type = "simulation"
            elif transport_type == "docker":
                transport = DockerExecTransport(target)
                target_name = f"docker://{target}"
            elif transport_type == "ssh":
                host = params.get("host", "127.0.0.1")
                port = int(params.get("port", 22))
                user = params.get("user", "root")
                password = params.get("password") or os.getenv("SSH_PASSWORD")
                key_path = params.get("key_path")
                transport = SSHTransport(
                    host=host,
                    user=user,
                    port=port,
                    key_path=key_path,
                    password=password
                )
                target_name = f"ssh://{user}@{host}:{port}"
            elif transport_type == "local":
                transport = LocalTransport()
                target_name = "localhost (local)"
            else:
                send_sse("error", {"message": f"Unsupported transport: {transport_type}"})
                return

            total_cmds = len(COMMAND_ALLOWLIST)
            send_sse("start", {
                "target_host": target_name,
                "transport": transport_type,
                "total_commands": total_cmds,
                "timestamp": datetime.now(timezone.utc).isoformat()
            })

            # 2. Execute commands sequentially with live streaming
            raw_outputs: Dict[str, CommandResult] = {}
            for i, (cmd_key, spec) in enumerate(COMMAND_ALLOWLIST.items()):
                feeds = ", ".join(spec.get("feeds_rules", []))
                send_sse("command_start", {
                    "step": i + 1,
                    "total": total_cmds,
                    "cmd_key": cmd_key,
                    "command": " ".join(spec["exec"]),
                    "rule_id": feeds or cmd_key,
                    "description": spec.get("description", "")
                })

                import time
                time.sleep(0.1)  # Smooth real-time visual pacing

                res = transport.run_command(spec["exec"], timeout=spec["timeout_sec"])
                if res.exit_code == 127 and "fallback_exec" in spec:
                    fallback_res = transport.run_command(spec["fallback_exec"], timeout=spec["timeout_sec"])
                    if fallback_res.exit_code != 127:
                        res = fallback_res

                raw_outputs[cmd_key] = res

                findings_for_cmd = CISRuleEngine.evaluate_by_command(cmd_key, res)

                send_sse("command_done", {
                    "step": i + 1,
                    "total": total_cmds,
                    "cmd_key": cmd_key,
                    "command": res.command,
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "exit_code": res.exit_code,
                    "duration_ms": res.duration_ms,
                    "findings": [f.to_dict() for f in findings_for_cmd]
                })

            # 3. Deterministic evaluation & prioritization
            findings = CISRuleEngine.evaluate_all(raw_outputs)
            fix_list = Prioritizer.prioritize_findings(findings, target_name=target_name, use_llm=use_llm)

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

            report = AuditReport(
                audit_metadata=metadata,
                summary=summary,
                evaluation_results=findings,
                prioritized_fix_list=fix_list
            )
            report_dict = report.to_dict()

            # Save report
            safe_ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_target = target.replace("/", "_").replace(":", "_").replace("@", "_")
            report_filename = f"report_{safe_target}_{safe_ts}.json"
            filepath = os.path.join(REPORTS_DIR, report_filename)
            with open(filepath, "w") as f:
                json.dump(report_dict, f, indent=2)

            report_dict["report_filename"] = report_filename

            send_sse("complete", {
                "report": report_dict
            })

        except Exception as e:
            send_sse("error", {"message": str(e)})
        finally:
            if transport:
                transport.close()

    def _handle_post_diff(self, payload: Dict[str, Any]):
        """Computes differential re-audit between baseline and current report."""
        baseline = payload.get("baseline")
        current = payload.get("current")

        if not baseline or not current:
            self._send_error_json("Both 'baseline' and 'current' reports are required for diff", 400)
            return

        try:
            diff_result = compute_audit_diff(baseline, current)
            self._send_json(diff_result)
        except Exception as e:
            self._send_error_json(f"Failed to compute audit diff: {str(e)}", 500)

    def _handle_save_report(self, payload: Dict[str, Any]):
        """Saves a report to disk."""
        name = payload.get("name", "custom_report.json")
        data = payload.get("data", {})
        filepath = os.path.join(REPORTS_DIR, os.path.basename(name))
        with open(filepath, "w") as f:
            json.dump(data, f, indent=2)
        self._send_json({"status": "saved", "filename": os.path.basename(name)})

    def _handle_get_reports(self):
        """Lists all saved report files."""
        files = []
        if os.path.exists(REPORTS_DIR):
            for fname in sorted(os.listdir(REPORTS_DIR), reverse=True):
                if fname.endswith(".json"):
                    fpath = os.path.join(REPORTS_DIR, fname)
                    stat = os.stat(fpath)
                    files.append({
                        "filename": fname,
                        "size_bytes": stat.st_size,
                        "modified": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()
                    })
        self._send_json({"reports": files})

    def _handle_get_fleet_stats(self):
        """Returns aggregated analytics for the 1,000-node fleet dataset."""
        demo_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_data_1000.json")
        if os.path.exists(demo_file):
            with open(demo_file, "r") as f:
                data = json.load(f)
            self._send_json({
                "fleet_summary": data.get("fleet_summary", {}),
                "total_nodes": data.get("total_nodes", 1000),
                "generated_at": data.get("generated_at", "")
            })
        else:
            self._send_error_json("1,000 demo dataset not generated yet. Run scripts/generate_1000_reports.py.", 404)

    def _handle_get_fleet_nodes(self, params: Dict[str, Any]):
        """Returns paginated, searchable node reports from the 1,000 dataset."""
        demo_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_data_1000.json")
        if not os.path.exists(demo_file):
            self._send_error_json("Fleet dataset not found", 404)
            return

        with open(demo_file, "r") as f:
            data = json.load(f)

        reports = data.get("reports", [])
        
        # Filtering
        search = params.get("search", "").lower().strip()
        env_filter = params.get("env", "").lower().strip()
        risk_filter = params.get("risk", "").lower().strip()

        if search:
            reports = [r for r in reports if search in r["hostname"].lower() or search in r["target"].lower() or search in r["role"].lower() or search in r["node_id"].lower()]
        if env_filter and env_filter != "all":
            reports = [r for r in reports if env_filter in r["environment"].lower()]
        if risk_filter and risk_filter != "all":
            if risk_filter == "hardened":
                reports = [r for r in reports if r["score"] >= 80]
            elif risk_filter == "moderate":
                reports = [r for r in reports if 50 <= r["score"] < 80]
            elif risk_filter == "vulnerable":
                reports = [r for r in reports if r["score"] < 50]

        total_filtered = len(reports)
        page = max(1, int(params.get("page", 1)))
        limit = max(1, min(100, int(params.get("limit", 15))))
        start_idx = (page - 1) * limit
        end_idx = start_idx + limit

        paginated_reports = reports[start_idx:end_idx]

        self._send_json({
            "page": page,
            "limit": limit,
            "total_items": total_filtered,
            "total_pages": max(1, (total_filtered + limit - 1) // limit),
            "nodes": paginated_reports
        })

    def _handle_get_report_by_name(self, filename: str):
        filepath = os.path.join(REPORTS_DIR, filename)
        if not os.path.exists(filepath):
            self._send_error_json("Report file not found", 404)
            return
        with open(filepath, "r") as f:
            data = json.load(f)
        self._send_json(data)

    def _handle_sample_audit(self):
        """Returns built-in sample audit baseline & current for immediate UI exploration."""
        baseline_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "baseline_report.json")
        current_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "current_report.json")
        
        baseline_data = {}
        current_data = {}
        if os.path.exists(baseline_path):
            with open(baseline_path, "r") as f:
                baseline_data = json.load(f)
        if os.path.exists(current_path):
            with open(current_path, "r") as f:
                current_data = json.load(f)
        
        self._send_json({
            "baseline": baseline_data,
            "current": current_data
        })

    def _handle_download_pdf(self):
        pdf_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "CIS_Audit_Agent_Project_Report.pdf")
        if not os.path.exists(pdf_path):
            try:
                import subprocess
                subprocess.run(["python3", "scripts/generate_pdf_report.py"], check=True)
            except Exception as e:
                self._send_error_json(f"PDF generation failed: {e}", 500)
                return

        with open(pdf_path, "rb") as f:
            pdf_bytes = f.read()

        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", 'inline; filename="CIS_Audit_Agent_Project_Report.pdf"')
        self.send_header("Content-Length", str(len(pdf_bytes)))
        self.end_headers()
        self.wfile.write(pdf_bytes)


def run_server(host: str = "0.0.0.0", port: int = 8080):
    server_address = (host, port)
    httpd = HTTPServer(server_address, CISWebHandler)
    print(f"================================================================")
    print(f" 🛡️  CIS Audit Agent - Linux Web Dashboard & Hosting Server")
    print(f"================================================================")
    print(f" [*] Web UI URL:        http://{host}:{port}")
    print(f" [*] REST API Health:   http://{host}:{port}/health")
    print(f" [*] Target Discovery:  http://{host}:{port}/api/targets")
    print(f" [*] Reports Directory: {REPORTS_DIR}")
    print(f"================================================================")
    print(f" [✓] Ready to accept audit requests on Linux...")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Shutting down CIS Audit Agent Web Server.")
        httpd.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CIS Audit Agent Web Hosting Server")
    parser.add_argument("--host", default="0.0.0.0", help="Host address to bind to (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    args = parser.parse_args()
    run_server(args.host, args.port)
