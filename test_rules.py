"""Unit tests for all 10 CIS rule parsers."""

from cis_audit.models import CommandResult
from cis_audit.rule_engine import CISRuleEngine


def test_cis_5_2_10_ssh_root_login():
    # Pass case
    pass_res = CommandResult("CMD_01", "sshd -T", "permitrootlogin no\nport 22", "", 0)
    assert CISRuleEngine.evaluate_cis_5_2_10(pass_res).status == "PASS"

    # Fail cases
    fail_res = CommandResult("CMD_01", "sshd -T", "permitrootlogin yes\nport 22", "", 0)
    assert CISRuleEngine.evaluate_cis_5_2_10(fail_res).status == "FAIL"

    fail_res2 = CommandResult("CMD_01", "sshd -T", "permitrootlogin prohibit-password\n", "", 0)
    assert CISRuleEngine.evaluate_cis_5_2_10(fail_res2).status == "FAIL"

    # Unknown case
    err_res = CommandResult("CMD_01", "sshd -T", "", "sshd: command not found", 127)
    assert CISRuleEngine.evaluate_cis_5_2_10(err_res).status == "UNKNOWN"


def test_cis_5_2_11_ssh_password_auth():
    # Pass
    pass_res = CommandResult("CMD_01", "sshd -T", "passwordauthentication no", "", 0)
    assert CISRuleEngine.evaluate_cis_5_2_11(pass_res).status == "PASS"

    # Fail
    fail_res = CommandResult("CMD_01", "sshd -T", "passwordauthentication yes", "", 0)
    assert CISRuleEngine.evaluate_cis_5_2_11(fail_res).status == "FAIL"


def test_cis_6_1_2_passwd_perms():
    # Pass: 644 root:root (uid 0, gid 0)
    pass_res = CommandResult("CMD_02", "stat ...", "644 0 0 /etc/passwd\n", "", 0)
    assert CISRuleEngine.evaluate_cis_6_1_2(pass_res).status == "PASS"

    # Fail: 777
    fail_res = CommandResult("CMD_02", "stat ...", "777 0 0 /etc/passwd\n", "", 0)
    assert CISRuleEngine.evaluate_cis_6_1_2(fail_res).status == "FAIL"

    # Fail: non-root UID
    fail_res2 = CommandResult("CMD_02", "stat ...", "644 1000 0 /etc/passwd\n", "", 0)
    assert CISRuleEngine.evaluate_cis_6_1_2(fail_res2).status == "FAIL"


def test_cis_6_1_3_shadow_perms():
    # Pass: 640 root:shadow
    pass_res = CommandResult("CMD_03", "stat ...", "640 0 42 /etc/shadow\n", "", 0)
    assert CISRuleEngine.evaluate_cis_6_1_3(pass_res).status == "PASS"

    # Pass: 600 root:root
    pass_res2 = CommandResult("CMD_03", "stat ...", "600 0 0 /etc/shadow\n", "", 0)
    assert CISRuleEngine.evaluate_cis_6_1_3(pass_res2).status == "PASS"

    # Fail: 666
    fail_res = CommandResult("CMD_03", "stat ...", "666 0 0 /etc/shadow\n", "", 0)
    assert CISRuleEngine.evaluate_cis_6_1_3(fail_res).status == "FAIL"

    # Unknown: Permission denied
    perm_res = CommandResult("CMD_03", "stat ...", "", "stat: cannot statx '/etc/shadow': Permission denied", 1)
    assert CISRuleEngine.evaluate_cis_6_1_3(perm_res).status == "UNKNOWN"


def test_cis_5_4_1_empty_passwords():
    # Pass: zero accounts
    pass_res = CommandResult("CMD_04", "awk ...", "", "", 0)
    assert CISRuleEngine.evaluate_cis_5_4_1(pass_res).status == "PASS"

    # Fail: account found
    fail_res = CommandResult("CMD_04", "awk ...", "guestuser\n", "", 0)
    f = CISRuleEngine.evaluate_cis_5_4_1(fail_res)
    assert f.status == "FAIL"
    assert "guestuser" in f.evidence


def test_cis_5_3_4_sudoers_nopasswd():
    # Pass: grep returns 1 (no match)
    pass_res = CommandResult("CMD_05", "grep ...", "", "", 1)
    assert CISRuleEngine.evaluate_cis_5_3_4(pass_res).status == "PASS"

    # Fail: grep found NOPASSWD line
    fail_res = CommandResult("CMD_05", "grep ...", "/etc/sudoers:25:ALL ALL=(ALL) NOPASSWD: ALL", "", 0)
    assert CISRuleEngine.evaluate_cis_5_3_4(fail_res).status == "FAIL"


def test_cis_3_5_1_firewall_status():
    # Pass: ufw active
    pass_res = CommandResult("CMD_06", "ufw status", "Status: active\n", "", 0)
    assert CISRuleEngine.evaluate_cis_3_5_1(pass_res).status == "PASS"

    # Fail: ufw inactive
    fail_res = CommandResult("CMD_06", "ufw status", "Status: inactive\n", "", 0)
    assert CISRuleEngine.evaluate_cis_3_5_1(fail_res).status == "FAIL"

    # Unknown: ufw not installed
    unknown_res = CommandResult("CMD_06", "ufw status", "", "ufw: command not found", 127)
    assert CISRuleEngine.evaluate_cis_3_5_1(unknown_res).status == "UNKNOWN"


def test_cis_5_4_1_1_login_defs_max_days():
    # Pass: PASS_MAX_DAYS 90
    pass_res = CommandResult("CMD_08", "grep ...", "PASS_MAX_DAYS\t90\n", "", 0)
    assert CISRuleEngine.evaluate_cis_5_4_1_1(pass_res).status == "PASS"

    # Fail: PASS_MAX_DAYS 99999
    fail_res = CommandResult("CMD_08", "grep ...", "PASS_MAX_DAYS 99999\n", "", 0)
    assert CISRuleEngine.evaluate_cis_5_4_1_1(fail_res).status == "FAIL"


def test_cis_1_1_21_world_writable():
    # Pass: empty stdout
    pass_res = CommandResult("CMD_09", "find ...", "", "", 0)
    assert CISRuleEngine.evaluate_cis_1_1_21(pass_res).status == "PASS"

    # Fail: world-writable file found
    fail_res = CommandResult("CMD_09", "find ...", "-rwxrwxrwx 1 root root /etc/insecure.conf\n", "", 0)
    assert CISRuleEngine.evaluate_cis_1_1_21(fail_res).status == "FAIL"


def test_cis_1_8_1_auto_updates():
    # Pass
    pass_res = CommandResult(
        "CMD_10", "cat ...",
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
        "", 0
    )
    assert CISRuleEngine.evaluate_cis_1_8_1(pass_res).status == "PASS"

    # Fail
    fail_res = CommandResult("CMD_10", "cat ...", 'APT::Periodic::Unattended-Upgrade "0";\n', "", 0)
    assert CISRuleEngine.evaluate_cis_1_8_1(fail_res).status == "FAIL"
