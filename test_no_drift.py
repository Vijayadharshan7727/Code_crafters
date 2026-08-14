"""Tests validating zero-drift reproducibility across multiple evaluation runs."""

from cis_audit.models import CommandResult
from cis_audit.rule_engine import CISRuleEngine
from cis_audit.prioritizer import Prioritizer


def test_zero_drift_on_repeated_runs():
    # Mock output dictionary simulating a realistic mixed host
    mock_outputs = {
        "CMD_SSH_CONFIG": CommandResult("CMD_01", "sshd -T", "permitrootlogin yes\npasswordauthentication no", "", 0),
        "CMD_PASSWD_PERMS": CommandResult("CMD_02", "stat ...", "644 0 0 /etc/passwd\n", "", 0),
        "CMD_SHADOW_PERMS": CommandResult("CMD_03", "stat ...", "666 0 0 /etc/shadow\n", "", 0),
        "CMD_EMPTY_PASSWD": CommandResult("CMD_04", "awk ...", "baduser\n", "", 0),
        "CMD_SUDOERS_NOPASSWD": CommandResult("CMD_05", "grep ...", "ALL ALL=(ALL) NOPASSWD: ALL\n", "", 0),
        "CMD_FIREWALL_STATUS": CommandResult("CMD_06", "ufw status", "Status: inactive\n", "", 0),
        "CMD_LISTENING_PORTS": CommandResult("CMD_07", "ss -tuln", "tcp LISTEN 0.0.0.0:22\n", "", 0),
        "CMD_LOGIN_DEFS": CommandResult("CMD_08", "grep ...", "PASS_MAX_DAYS 99999\n", "", 0),
        "CMD_WORLD_WRITABLE": CommandResult("CMD_09", "find ...", "-rwxrwxrwx 1 root root /etc/test.conf\n", "", 0),
        "CMD_AUTO_UPDATES": CommandResult("CMD_10", "cat ...", "", "File not found", 1)
    }

    # Run 1
    findings_1 = CISRuleEngine.evaluate_all(mock_outputs)
    fix_list_1 = Prioritizer.prioritize_findings(findings_1, "test-target", use_llm=False)

    # Run 2
    findings_2 = CISRuleEngine.evaluate_all(mock_outputs)
    fix_list_2 = Prioritizer.prioritize_findings(findings_2, "test-target", use_llm=False)

    # 1. Verify finding verdicts match exactly
    assert len(findings_1) == len(findings_2) == 10
    for f1, f2 in zip(findings_1, findings_2):
        assert f1.rule_id == f2.rule_id
        assert f1.status == f2.status
        assert f1.evidence == f2.evidence

    # 2. Verify fix list ordering and content match exactly
    assert len(fix_list_1) == len(fix_list_2)
    for x1, x2 in zip(fix_list_1, fix_list_2):
        assert x1.priority == x2.priority
        assert x1.rule_id == x2.rule_id
        assert x1.fix_command == x2.fix_command
        assert x1.why_it_matters == x2.why_it_matters
        assert x1.blast_radius == x2.blast_radius
