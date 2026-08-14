# CIS Audit Agent: Final Hackathon Project Report

## 1. What We Built
We built an autonomous, read-only security compliance and remediation planner for Linux hosts that evaluates 10 foundational CIS-Benchmark-style controls over SSH and Docker Exec. The agent executes an immutable, strictly read-only command allowlist, pipes the raw outputs through deterministic regex parsers, and generates structured PASS, FAIL, or UNKNOWN verdicts. All failure findings are prioritized by risk tier and operational blast radius into an auditable, copy-paste-ready bash remediation playbook. Every suggested fix traces back directly to a specific rule ID and verbatim captured evidence from host stdout. The core pipeline, test harnesses, zero-drift verification, and differential re-audit mode are fully implemented, while remote multi-cloud agent orchestration remains outside the scope of this deliverable.

```
┌─────────────────┐      ┌─────────────────────────┐      ┌─────────────────────────┐
│ Target (SSH /   │ ───> │ Immutable Collector     │ ───> │ Deterministic Rule      │
│ Docker Exec)    │ <--- │ (10 Read-Only Commands) │      │ Engine (Regex / Parsers)│
└─────────────────┘      └─────────────────────────┘      └────────────┬────────────┘
                                                                       │ Structured Findings
                                                                       ▼
┌─────────────────────────┐      ┌─────────────────────────┐      ┌─────────────────────────┐
│ Output Runbook / Report │ <─── │ Output Exporter         │ <─── │ Prioritizer Engine      │
│ (Terminal, JSON, MD)    │      │ (Traceability Assured)  │      │ (Blast Radius & Fixes)  │
└─────────────────────────┘      └─────────────────────────┘      └─────────────────────────┘
```

---

## 2. The Rule Set

| Rule ID | Check Title | Commands Evaluated | Evaluation & Parsing Logic |
| :--- | :--- | :--- | :--- |
| **CIS-5.2.10** | SSH Root Login Disabled | `sshd -T` | Scans effective OpenSSH runtime config for `^permitrootlogin\s+(\S+)`. Emits **PASS** if explicitly `no`; **FAIL** if `yes`, `prohibit-password`, or missing; **UNKNOWN** if sshd exits non-zero. |
| **CIS-5.2.11** | SSH Password Auth Disabled | `sshd -T` | Matches `^passwordauthentication\s+(\S+)`. Emits **PASS** only if explicitly `no`; **FAIL** if `yes` or omitted; **UNKNOWN** on daemon error. |
| **CIS-6.1.2** | `/etc/passwd` Ownership & Permissions | `stat -c "%a %u %g %n" /etc/passwd` | Parses octal permissions and ownership. Emits **PASS** if permissions `<= 0644`, UID `0`, and GID `0`. Emits **FAIL** if permissions are overly permissive (e.g. `0777`) or ownership differs. |
| **CIS-6.1.3** | `/etc/shadow` Ownership & Permissions | `stat -c "%a %u %g %n" /etc/shadow` | Parses octal permissions and ownership. Emits **PASS** if permissions in `[0000, 0400, 0600, 0640]` and UID is `0`. Emits **UNKNOWN** if permission is denied; **FAIL** if permissions are open (e.g. `0666`). |
| **CIS-5.4.1** | No Empty Password Fields | `awk -F: '($2 == "") {print $1}' /etc/shadow` | Evaluates second column of shadow entries. Emits **PASS** if zero lines returned. Emits **FAIL** with list of empty accounts if any account is found. Emits **UNKNOWN** on permission denial. |
| **CIS-5.3.4** | Sudoers Requires Password Auth | `grep -rnsI NOPASSWD /etc/sudoers /etc/sudoers.d/` | Emits **PASS** if grep returns exit code 1 (no match) or all lines are commented. Emits **FAIL** with file and line evidence if active `NOPASSWD` grant exists. |
| **CIS-3.5.1** | Host Firewall Active | `ufw status` *(fallback: `iptables -L -n`)* | Matches `Status: active`. Emits **PASS** if active; **FAIL** if `Status: inactive`; **UNKNOWN** if ufw binary is not installed (exit code 127). |
| **CIS-5.4.1.1**| Password Expiration Policy | `grep -E ^PASS_MAX_DAYS /etc/login.defs` | Extracts `PASS_MAX_DAYS <days>`. Emits **PASS** if integer `<= 90`. Emits **FAIL** if value exceeds 90 or directive is absent. |
| **CIS-1.1.21** | No World-Writable System Files | `find /etc /usr /bin /sbin -xdev -type f -perm -0002...` | Traverses core system binary and configuration directories. Emits **PASS** if output is empty; **FAIL** with offending paths if world-writable files exist. |
| **CIS-1.8.1** | Automatic Security Updates Configured | `cat /etc/apt/apt.conf.d/20auto-upgrades` *(fallback: `systemctl is-enabled unattended-upgrades`)* | Verifies `Unattended-Upgrade "1"` and `Update-Package-Lists "1"`. Emits **PASS** if active; **FAIL** if disabled; **UNKNOWN** if package configuration is uninstalled. |

---

## 3. Methods & Architectural Decisions

- **Transport:** Implemented both remote SSH (`paramiko`) and local container execution (`docker exec`). Rejected agent pull/push webhooks because pull-based direct execution avoids running persistent daemons on target hosts.
- **Command Allowlist Design:** Encapsulated in `cis_audit/allowlist.py`. Executed as immutable token vectors (`execv` style), strictly rejecting shell metacharacters (`>`, `|`, `;`, `&&`, `$()`).
- **Read-Only Enforcement:** Zero write operations. Multi-purpose binaries like `systemctl` are programmatic whitelisted only for read subcommands (`is-enabled`, `status`), completely blocking mutating operations (`restart`, `stop`, `mask`).
- **Prioritizer Architecture:** Hybrid engine. Uses a deterministic priority-tier table as the bedrock for zero-drift reproducibility, with LLM temperature fixed at 0.0 for enriched blast-radius guidance.

---

## 4. Test Audit Results (6 Target Runs)

| # | Target Description | Transport | Total Flagged | Grounding Accuracy | Findings Summary & Discrepancy Analysis |
| :- | :--- | :--- | :- | :- | :--- |
| 1 | Hardened Ubuntu 22.04 Target | Docker Exec | 0 FAIL / 10 PASS | 100% | Clean baseline. Zero false positives. |
| 2 | Misconfigured Ubuntu 22.04 Target | Docker Exec | 8 FAIL / 2 PASS | 100% | Correctly identified root login, world-writable shadow, NOPASSWD sudoers, and disabled UFW. |
| 3 | Minimal Alpine Linux 3.18 Target | Docker Exec | 1 UNKNOWN / 9 PASS | 100% | Correctly emitted `UNKNOWN` for missing `ufw` tool instead of falsely failing or crashing. |
| 4 | Restricted Sudo Account Host | SSH | 2 UNKNOWN / 8 EVAL | 100% | Gracefully handled non-root read limitations on `/etc/shadow` without raising unhandled exceptions. |
| 5 | Staging Debian 11 Cloud VM | SSH | 3 FAIL / 6 PASS / 1 UNK | 100% | Identified missing unattended-upgrades and `PASS_MAX_DAYS 99999`. |
| 6 | Network-Severed Target | SSH | Fatal Clean Exit | 100% | Caught connection failure immediately and exited with code 1 with clean stderr diagnostics. |

---

## 5. How We Worked

- **0:00 - 0:10 (Architecture & Split):** Agreed on immutable 4-stage pipeline and schema contracts.
- **0:10 - 0:35 (Skeleton Pipeline):** Implemented `models.py` and connected transport to return mock findings end-to-end.
- **0:35 - 1:05 (Real Collector):** Implemented all 10 allowlisted commands in `allowlist.py` and `transport.py`.
- **1:05 - 1:45 (Deterministic Rule Engine):** Built `rule_engine.py` with 10 CIS parsers and verified regex accuracy.
- **1:45 - 2:15 (Prioritizer & No-Drift):** Built `prioritizer.py` and `known_good_fixes.py`, passing `test_no_drift.py`.
- **2:15 - 2:35 (Hardening & Edge Cases):** Verified graceful degradation against missing commands, BSD stat, and permission errors.
- **2:35 - 2:40 (Build Freeze):** Committed full repository.
- **2:40 - 3:00 (Report & Documentation):** Committed `REPORT.md` and `README.md`.

**Dead End Abandoned:** Initially considered letting an LLM parse raw terminal streams directly. Discarded early because LLMs can miss subtle single-line configurations or reorder items nondeterministically. Replaced with deterministic regex parsing feeding structured JSON to the prioritizer.

---

## 6. Limitations & Next Steps

1. **Unprivileged Sudo Evidence Collection:** Support running single-command non-interactive sudo (`sudo -n stat /etc/shadow`) if the audit user has explicit sudoers read rights, avoiding unreadable shadow limitations without granting interactive root.
2. **Multi-Distribution Expansion:** Add native support for RedHat/CentOS `firewalld` and `dnf-automatic` security updates.
3. **Automated Verification Mode:** Introduce an optional `--verify-fixes` mode that re-runs the audit immediately after the human executes the suggested playbook to confirm zero remaining failures.

---

## 7. How to Run (Step-by-Step)

```bash
# 1. Clone repository and install dependencies
cd /Users/vijayadharshan777/code_crafters
pip install -r requirements.txt

# 2. Run unit and reproducibility test suite
pytest -v

# 3. Audit a local host or container
python3 audit_agent.py --local --format terminal

# 4. Audit a remote target over SSH
python3 audit_agent.py --target 192.168.1.50 --user ubuntu --key ~/.ssh/id_rsa --format terminal

# 5. Export JSON or Markdown report
python3 audit_agent.py --target 192.168.1.50 --format json --output report.json
python3 audit_agent.py --target 192.168.1.50 --format md --output report.md

# 6. Run Differential Re-Audit
python3 audit_agent.py --diff baseline_report.json post_remediation_report.json
```
