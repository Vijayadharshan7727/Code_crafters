# CIS Audit Agent: Automated Linux Compliance & Remediation Planner

[![Tests](https://img.shields.io/badge/pytest-passing-brightgreen)](tests/)
[![CIS Benchmark](https://img.shields.io/badge/CIS%20Benchmark-Linux%20v2.0-blue)](https://www.cisecurity.org/)
[![Safety](https://img.shields.io/badge/Safety-Strictly%20Read--Only-red)](cis_audit/allowlist.py)
[![Drift](https://img.shields.io/badge/Reproducibility-Zero%20Drift-brightgreen)](tests/test_no_drift.py)

An autonomous, read-only Linux CIS audit agent that connects to target hosts over SSH or Docker, evaluates security posture against 10 foundational CIS controls, and generates prioritized, copy-paste-ready remediation plans grounded in verbatim command output.

---

## 🚀 Key Highlights

- **Strictly Read-Only:** Enforces an immutable 10-command allowlist with zero mutation capability.
- **Auditable Evidence Grounding:** Every fix item is tied to a `rule_id`, exact executed command, and raw stdout excerpt.
- **Zero-Drift Guarantee:** Deterministic parsing and composite ranking ensure identical results across runs.
- **Dual Transport:** Seamlessly targets remote hosts via SSH or local Docker containers via `docker exec`.
- **Differential Re-Audit Engine:** Compares audit runs to track remediations, persisting issues, and regressions over time.

---

## 📦 Project Structure

```
.
├── audit_agent.py               # Main CLI executable
├── cis_audit/                   # Core agent package
│   ├── __init__.py              # Versioning
│   ├── allowlist.py             # 10-command read-only allowlist & safety validator
│   ├── diff.py                  # Differential re-audit analyzer
│   ├── known_good_fixes.py      # Ground-truth remediation repository & blast radius metadata
│   ├── models.py                # Dataclasses & serialization schemas
│   ├── prioritizer.py           # Ranking & remediation engine
│   ├── reporters.py             # Terminal (ANSI), JSON, and Markdown formatters
│   ├── rule_engine.py           # Deterministic CIS rule evaluators
│   └── transport.py             # SSH, Docker Exec, and Local transports
├── test_targets/                # Docker targets for testing & demo
│   ├── clean/Dockerfile         # Hardened target (passes all 10 checks)
│   ├── misconfigured/Dockerfile # Vulnerable target (fails all 10 checks)
│   └── broken/Dockerfile        # Broken target (tests graceful degradation)
├── tests/                       # Automated test suite
│   ├── test_allowlist.py        # Validates zero-mutation invariant
│   ├── test_diff.py             # Tests differential re-audit comparisons
│   ├── test_no_drift.py         # Validates zero-drift reproducibility
│   └── test_rules.py            # Unit tests for all 10 CIS rule parsers
├── REPORT.md                    # Formal Hackathon Submission Report
├── README.md                    # Project documentation
└── requirements.txt             # Python dependencies
```

---

## ⚡ Quick Start

### 1. Installation
```bash
git clone https://github.com/team/cis-audit-agent.git
cd cis-audit-agent
pip install -r requirements.txt
```

### 2. 🐧 1-Click Linux Hosting (Web Dashboard & Targets)
```bash
# Launch full stack with Docker Compose:
./scripts/deploy-linux.sh docker

# Access Web Dashboard at http://localhost:8080
```
*See [HOSTING_GUIDE.md](file:///Users/vijayadharshan777/code_crafters/HOSTING_GUIDE.md) for full Systemd, Nginx, and Cloud VPS setup instructions.*

### 3. Run Test Suite
```bash
pytest -v
```

### 4. CLI Usage Examples

#### Audit Remote Host over SSH:
```bash
python3 audit_agent.py --target 192.168.1.100 --user ubuntu --key ~/.ssh/id_rsa --format terminal
```

#### Audit Docker Container:
```bash
python3 audit_agent.py --docker target_container_name --format terminal
```

#### Export to JSON or Markdown Runbook:
```bash
python3 audit_agent.py --target 192.168.1.100 --format json --output report.json
python3 audit_agent.py --target 192.168.1.100 --format md --output RUNBOOK.md
```

#### Compare Baseline and Post-Fix Audits (Differential Mode):
```bash
python3 audit_agent.py --diff baseline.json current.json
```

---

## 🛡️ CIS Rules Implemented

| Rule ID | Title | Command | Target Compliance |
| :--- | :--- | :--- | :--- |
| `CIS-5.2.10` | SSH Root Login Disabled | `sshd -T` | `PermitRootLogin no` |
| `CIS-5.2.11` | SSH Password Auth Disabled | `sshd -T` | `PasswordAuthentication no` |
| `CIS-6.1.2` | `/etc/passwd` Ownership & Perms | `stat /etc/passwd` | Permissions `<= 0644`, owned by `root:root` |
| `CIS-6.1.3` | `/etc/shadow` Ownership & Perms | `stat /etc/shadow` | Permissions `<= 0640`, owned by `root:shadow/root` |
| `CIS-5.4.1` | No Empty Password Fields | `awk /etc/shadow` | No active user account with empty password hash |
| `CIS-5.3.4` | Sudoers Requires Password | `grep /etc/sudoers*` | No active blanket `NOPASSWD` entries |
| `CIS-3.5.1` | Host Firewall Active | `ufw status` | `Status: active` |
| `CIS-5.4.1.1`| Password Expiration Policy | `grep /etc/login.defs` | `PASS_MAX_DAYS <= 90` |
| `CIS-1.1.21` | No World-Writable Files | `find /etc /usr...` | Zero world-writable files in system paths |
| `CIS-1.8.1` | Automatic Security Updates | `cat 20auto-upgrades` | `Unattended-Upgrade "1"` and `Update-Package-Lists "1"` |

---

## 📜 License
MIT License. Built for hackathons, automated DevSecOps pipelines, and Linux infrastructure audits.
