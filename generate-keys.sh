#!/usr/bin/env bash
# ==============================================================================
# Generate Dedicated Audit SSH Keypair for Passwordless CIS Audits
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
KEYS_DIR="$PROJECT_ROOT/keys"

mkdir -p "$KEYS_DIR"

KEY_FILE="$KEYS_DIR/id_rsa_audit"

if [ -f "$KEY_FILE" ]; then
    echo "[!] Existing audit key found at $KEY_FILE, skipping generation."
else
    echo "[*] Generating 4096-bit RSA SSH keypair for CIS Audit Agent..."
    ssh-keygen -t rsa -b 4096 -f "$KEY_FILE" -N "" -C "cis-audit-agent@linux-host"
    chmod 600 "$KEY_FILE"
    chmod 644 "${KEY_FILE}.pub"
    echo "[✓] SSH keypair generated successfully in $KEYS_DIR"
fi

echo "Public Key:"
cat "${KEY_FILE}.pub"
