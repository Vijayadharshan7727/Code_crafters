# 🐧 CIS Audit Agent - Linux Hosting & Deployment Guide

This guide covers all methods to host and deploy the **CIS Audit Agent** and its multi-target Linux compliance environment on Linux servers (Ubuntu, Debian, RHEL, CentOS, Rocky Linux, Arch Linux, or Cloud VPS instances on AWS, GCP, DigitalOcean, Hetzner).

---

## 🏗️ Architecture Overview

The Linux hosting suite offers two hosting architectures:

```
┌────────────────────────────────────────────────────────────────────────────┐
│                        LINUX HOST SERVER / VPS                             │
│                                                                            │
│   ┌────────────────────────────────────────────────────────────────────┐   │
│   │ Nginx Reverse Proxy (Port 80 / 443 SSL)                            │   │
│   └─────────────────────────────────┬──────────────────────────────────┘   │
│                                     │ (http://localhost:8080)              │
│   ┌─────────────────────────────────▼──────────────────────────────────┐   │
│   │ CIS Audit Agent Web Dashboard & REST API Engine (Python 3.11)      │   │
│   │ [Local Systemd Service OR Containerized via Docker Compose]        │   │
│   └───────────────────┬────────────────────────────┬───────────────────┘   │
│                       │                            │                       │
│        Docker Socket (/var/run/docker.sock)        │ SSH Transports        │
│                       │                            │                       │
│       ┌───────────────▼───────────────┐            │                       │
│       │  test_targets/misconfigured   │<───────────┤ Port 2222 (Vulnerable)│
│       │  test_targets/clean           │<───────────┤ Port 2223 (Hardened)  │
│       │  test_targets/broken          │<───────────┘ Port 2224 (Alpine)    │
│       └───────────────────────────────┘                                    │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start: 1-Click Deployment (Recommended)

Run the included automated deployment script on your Linux machine:

```bash
# 1. Clone repository
git clone https://github.com/team/cis-audit-agent.git /opt/cis-audit-agent
cd /opt/cis-audit-agent

# 2. Deploy full Docker Compose stack (Web UI + 3 Test Target Nodes)
sudo ./scripts/deploy-linux.sh docker
```

Once running, access the Web Dashboard at **`http://<YOUR_SERVER_IP>:8080`**.

---

## 📦 Hosting Option A: Docker Compose Stack

The Docker Compose configuration spins up the web dashboard alongside three isolated test environments.

### 1. Build and Launch
```bash
docker compose build
docker compose up -d
```

### 2. Verify Services
```bash
docker compose ps
```

| Container | Internal Port | Host Port | Role |
| :--- | :--- | :--- | :--- |
| **`cis-agent-web`** | `8080` | `8080` | Web Dashboard & REST API |
| **`target-misconfigured`** | `22` | `2222` | Vulnerable Ubuntu 22.04 node |
| **`target-clean`** | `22` | `2223` | Hardened Ubuntu 22.04 node |
| **`target-broken`** | `22` | `2224` | Minimal Alpine 3.18 node |

### 3. Check Live Logs
```bash
docker compose logs -f cis-agent-web
```

### 4. Stop or Restart
```bash
docker compose restart
docker compose down
```

---

## ⚙️ Hosting Option B: Native Linux Systemd Daemon

If you prefer running directly on bare-metal or a Linux VM without Docker:

### 1. Install Dependencies
```bash
sudo apt-get update && sudo apt-get install -y python3 python3-pip openssh-client
pip3 install -r requirements.txt
```

### 2. Install Systemd Service Unit
```bash
sudo cp systemd/cis-audit.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cis-audit.service
```

### 3. Monitor Service Status
```bash
# Check status
sudo systemctl status cis-audit.service

# View live system journal logs
sudo journalctl -u cis-audit.service -f
```

---

## 🔒 Hosting Option C: Nginx Reverse Proxy with SSL (Production)

For production domain hosting with SSL certificates:

### 1. Install Nginx
```bash
sudo apt-get install -y nginx certbot python3-certbot-nginx
```

### 2. Configure Nginx Server Block
```bash
sudo cp nginx/cis-audit.conf /etc/nginx/sites-available/cis-audit
sudo ln -sf /etc/nginx/sites-available/cis-audit /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

### 3. Enable Free HTTPS / SSL via Let's Encrypt
```bash
sudo certbot --nginx -d cis-audit.yourdomain.com
```

---

## 🔑 SSH Key Configuration for Remote Audits

The CIS Audit Agent performs read-only audits over SSH using dedicated key authentication.

### Generate Audit Keypair:
```bash
./scripts/generate-keys.sh
```
This generates:
- Private Key: `keys/id_rsa_audit` (600 perms)
- Public Key: `keys/id_rsa_audit.pub` (644 perms)

### Authorize on Target Linux Servers:
Append the generated public key to `/root/.ssh/authorized_keys` or `/home/ubuntu/.ssh/authorized_keys` on your target hosts:
```bash
cat keys/id_rsa_audit.pub | ssh ubuntu@target-server "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys"
```

---

## 📡 REST API Reference

When hosted on Linux, the dashboard exposes REST API endpoints:

### 1. Healthcheck
```bash
curl http://localhost:8080/health
```
**Response:**
```json
{
  "status": "healthy",
  "version": "1.0.0",
  "allowlist_version": "1.0.0",
  "timestamp": "2026-08-14T10:00:00Z"
}
```

### 2. Discover Targets
```bash
curl http://localhost:8080/api/targets
```

### 3. Trigger Live Audit
```bash
curl -X POST http://localhost:8080/api/audit \
  -H "Content-Type: application/json" \
  -d '{
    "transport": "docker",
    "target": "target-misconfigured",
    "use_llm": false
  }'
```

### 4. Compute Differential Re-Audit
```bash
curl -X POST http://localhost:8080/api/diff \
  -H "Content-Type: application/json" \
  -d '{
    "baseline": { ... },
    "current": { ... }
  }'
```

---

## 🛡️ Firewall Configuration (UFW / Firewalld)

If UFW is active on your Linux host:
```bash
# Allow Web Dashboard
sudo ufw allow 8080/tcp comment 'CIS Audit Agent Web UI'

# Allow Test Target SSH ports (if hosting targets)
sudo ufw allow 2222/tcp comment 'Test Target Misconfigured'
sudo ufw allow 2223/tcp comment 'Test Target Clean'
sudo ufw allow 2224/tcp comment 'Test Target Broken'

# Allow Nginx Reverse Proxy (Port 80 and 443)
sudo ufw allow 'Nginx Full'
```
