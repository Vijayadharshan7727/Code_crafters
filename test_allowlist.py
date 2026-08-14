"""Tests for the read-only command allowlist."""

from cis_audit.allowlist import COMMAND_ALLOWLIST, is_command_safe, DISALLOWED_MUTATING_PATTERNS


def test_allowlist_count_and_keys():
    assert len(COMMAND_ALLOWLIST) == 10
    required_keys = [
        "CMD_SSH_CONFIG", "CMD_PASSWD_PERMS", "CMD_SHADOW_PERMS", "CMD_EMPTY_PASSWD",
        "CMD_SUDOERS_NOPASSWD", "CMD_FIREWALL_STATUS", "CMD_LISTENING_PORTS",
        "CMD_LOGIN_DEFS", "CMD_WORLD_WRITABLE", "CMD_AUTO_UPDATES"
    ]
    for k in required_keys:
        assert k in COMMAND_ALLOWLIST
        assert "exec" in COMMAND_ALLOWLIST[k]
        assert "timeout_sec" in COMMAND_ALLOWLIST[k]


def test_allowlist_is_strictly_read_only():
    """Verify that no allowlisted command contains write or mutation primitives."""
    for cmd_key, spec in COMMAND_ALLOWLIST.items():
        tokens = spec["exec"]
        assert is_command_safe(tokens), f"Command {cmd_key} failed safety check!"
        
        # Check against blacklist patterns
        joined = " ".join(tokens).lower()
        for bad_pat in DISALLOWED_MUTATING_PATTERNS:
            assert bad_pat not in tokens, f"Disallowed pattern '{bad_pat}' found in {cmd_key}"


def test_command_safety_validator_rejects_unsafe():
    """Verifies that is_command_safe rejects hostile/mutating commands."""
    assert not is_command_safe(["rm", "-rf", "/"])
    assert not is_command_safe(["chmod", "777", "/etc/shadow"])
    assert not is_command_safe(["cat", "/etc/passwd", ">", "/tmp/passwd"])
    assert not is_command_safe(["systemctl", "restart", "sshd"])
    assert not is_command_safe(["apt-get", "install", "curl"])
