#!/usr/bin/env python3
"""
Generates a comprehensive, publication-grade PDF Project Report and Problem Statement document
for the CIS Audit Agent project using ReportLab.
"""

import os
import sys
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.units import inch
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

OUTPUT_PDF = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "CIS_Audit_Agent_Project_Report.pdf")


class NumberedCanvas(canvas.Canvas):
    """Two-pass canvas for adding total page count and professional headers/footers."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748b"))

        # Header (pages > 1)
        if self._pageNumber > 1:
            self.drawString(54, 750, "CIS Audit Agent — Comprehensive Problem Statement & Architecture Report")
            self.setStrokeColor(colors.HexColor("#cbd5e1"))
            self.setLineWidth(0.5)
            self.line(54, 744, letter[0] - 54, 744)

        # Footer
        footer_text = f"Page {self._pageNumber} of {page_count}"
        self.drawRightString(letter[0] - 54, 36, footer_text)
        self.drawString(54, 36, "CONFIDENTIAL & PROPRIETARY — LINUX SECURITY COMPLIANCE AUTOMATION")
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.setLineWidth(0.5)
        self.line(54, 46, letter[0] - 54, 46)

        self.restoreState()


def build_pdf():
    doc = SimpleDocTemplate(
        OUTPUT_PDF,
        pagesize=letter,
        leftMargin=54,
        rightMargin=54,
        topMargin=54,
        bottomMargin=54
    )

    styles = getSampleStyleSheet()

    # Custom styles
    primary_color = colors.HexColor("#1e293b")
    accent_color = colors.HexColor("#4338ca")
    text_color = colors.HexColor("#334155")
    dark_bg = colors.HexColor("#0f172a")

    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=24,
        leading=28,
        textColor=accent_color,
        spaceAfter=6
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14
    )

    h1_style = ParagraphStyle(
        'Heading1_Custom',
        parent=styles['Heading1'],
        fontName='Helvetica-Bold',
        fontSize=15,
        leading=19,
        textColor=primary_color,
        spaceBefore=14,
        spaceAfter=8,
        keepWithNext=True
    )

    h2_style = ParagraphStyle(
        'Heading2_Custom',
        parent=styles['Heading2'],
        fontName='Helvetica-Bold',
        fontSize=11,
        leading=15,
        textColor=accent_color,
        spaceBefore=10,
        spaceAfter=4,
        keepWithNext=True
    )

    body_style = ParagraphStyle(
        'Body_Custom',
        parent=styles['BodyText'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=text_color,
        spaceAfter=6
    )

    bullet_style = ParagraphStyle(
        'Bullet_Custom',
        parent=body_style,
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=3
    )

    code_style = ParagraphStyle(
        'Code_Custom',
        parent=styles['Code'],
        fontName='Courier',
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#0f172a"),
        backColor=colors.HexColor("#f1f5f9"),
        borderColor=colors.HexColor("#cbd5e1"),
        borderWidth=0.5,
        borderPadding=6,
        spaceBefore=4,
        spaceAfter=8
    )

    callout_style = ParagraphStyle(
        'Callout_Custom',
        parent=body_style,
        fontName='Helvetica-Oblique',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1e40af"),
        backColor=colors.HexColor("#eff6ff"),
        borderColor=colors.HexColor("#93c5fd"),
        borderWidth=1,
        borderPadding=8,
        spaceBefore=6,
        spaceAfter=8
    )

    story = []

    # =========================================================================
    # 1. HEADER & COVER BANNER
    # =========================================================================
    story.append(Paragraph("CIS Audit Agent: Automated Linux Compliance & Remediation Planner", title_style))
    story.append(Paragraph("Comprehensive Project Problem Statement, Architecture, Technology Stack & Solution Analysis", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=accent_color, spaceBefore=2, spaceAfter=12))

    meta_table_data = [
        [
            Paragraph("<b>Version:</b> 1.0.0", body_style),
            Paragraph("<b>Benchmark:</b> CIS Linux Benchmark v2.0", body_style),
            Paragraph("<b>Safety:</b> Strictly Read-Only (Zero Mutation)", body_style)
        ],
        [
            Paragraph("<b>Domain:</b> Cloud DevSecOps & Compliance", body_style),
            Paragraph("<b>Transports:</b> SSH, Docker Exec, Local", body_style),
            Paragraph("<b>Reproducibility:</b> Zero-Drift Guarantee", body_style)
        ]
    ]
    meta_table = Table(meta_table_data, colWidths=[165, 170, 169])
    meta_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 10))

    # =========================================================================
    # 2. PROBLEM STATEMENT
    # =========================================================================
    story.append(Paragraph("1. Problem Statement", h1_style))
    story.append(Paragraph(
        "Modern cloud infrastructure relies heavily on Linux virtual machines, bare-metal servers, and containerized nodes. "
        "However, maintaining consistent adherence to industry-standard security benchmarks (such as the Center for Internet Security — CIS Controls) "
        "presents critical operational bottlenecks across engineering and DevSecOps teams:",
        body_style
    ))

    story.append(Paragraph("<b>1. Configuration Drift & Blind Spots:</b> Servers provisioned with secure baselines gradually drift over time as engineers install packages, debug issues, alter SSH configs, and weaken file permissions.", bullet_style))
    story.append(Paragraph("<b>2. Destructive & Unsafe Auditing Tools:</b> Many commercial compliance scanners execute intrusive scripts that risk mutating system state, restarting daemons during business hours, or breaking production workloads.", bullet_style))
    story.append(Paragraph("<b>3. Disconnected & Vague Remediation Advice:</b> Typical vulnerability reports issue generic recommendations (e.g. <i>'Secure SSH configuration'</i>) without providing the exact, copy-paste-ready commands grounded in the actual server's configuration files.", bullet_style))
    story.append(Paragraph("<b>4. Non-Deterministic Hallucinations:</b> Naive AI or LLM-only audit tools often hallucinate configuration keys, miss subtle single-line directives, or change verdicts between consecutive runs.", bullet_style))
    story.append(Paragraph("<b>5. Inability to Track Remediation Progress:</b> Teams lack automated differential re-audit engines to quantitatively prove which vulnerabilities were resolved post-fix, which persist, and whether regressions were introduced.", bullet_style))

    story.append(Spacer(1, 6))

    # =========================================================================
    # 3. TECHNOLOGIES & TOOLS USED
    # =========================================================================
    story.append(Paragraph("2. Technology Stack & Tools Used", h1_style))
    
    tech_data = [
        ["Layer / Component", "Technology / Library", "Role & Technical Advantage"],
        ["Core Pipeline", "Python 3.11+ / Dataclasses", "Type-safe data modeling, zero runtime bloat, deterministic execution"],
        ["Remote Transport", "Paramiko (SSH v2)", "Agentless remote command execution via key or password authentication"],
        ["Container Transport", "Docker Engine / docker exec", "Direct execution inside Linux containers via local Docker socket"],
        ["Allowlist Validator", "Token Vector Matcher", "Strict read-only enforcement rejecting mutating shell tokens (> , | , rm, kill)"],
        ["Rule Engine", "Deterministic Regex Parsers", "Zero-drift parser translating raw stdout to structured PASS/FAIL/UNKNOWN verdicts"],
        ["Prioritizer Engine", "Hybrid Risk Engine (LLM+Ground Truth)", "Composite ranking table + temperature 0.0 LLM for blast radius guidance"],
        ["Web Dashboard", "Vanilla HTML5 / Modern CSS / JS", "Glassmorphism dark-mode UI, live SVG gauges, zero heavy framework overhead"],
        ["Live Streaming", "Server-Sent Events (SSE)", "Real-time command-by-command stdout streaming & progress tracking"],
        ["Hosting & Ops", "Docker Compose / Systemd / Nginx", "1-click multi-container stack or managed Linux daemon service"],
        ["Testing & QA", "Pytest / Zero-Drift Suite", "15 automated unit & invariant tests verifying 100% reproducibility"]
    ]
    tech_table = Table(tech_data, colWidths=[100, 135, 269])
    tech_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(tech_table)
    story.append(Spacer(1, 10))

    # =========================================================================
    # 4. ARCHITECTURAL POSSIBILITIES & ALTERNATIVE APPROACHES
    # =========================================================================
    story.append(Paragraph("3. Possibilities & Architectural Alternatives Considered", h1_style))
    story.append(Paragraph(
        "To solve this problem statement, three architectural approaches were evaluated during system design:",
        body_style
    ))

    story.append(Paragraph("<b>Approach A: Resident Agent Daemon (Rejected)</b><br/>"
                           "Deploying a persistent agent daemon on every target node. <i>Disadvantage:</i> High maintenance overhead, memory consumption, security risk of running root daemons, and difficult cloud multi-tenant deployment.", body_style))

    story.append(Paragraph("<b>Approach B: Pure LLM Parsing (Rejected)</b><br/>"
                           "Piping raw terminal dumps directly into an LLM for verdict generation. <i>Disadvantage:</i> LLMs are non-deterministic, susceptible to prompt injections, prone to missing single-line configuration keys, and violate the Zero-Drift invariant.", body_style))

    story.append(Paragraph("<b>Approach C: Agentless Read-Only Token Vectors + Deterministic Engine (Chosen & Implemented)</b><br/>"
                           "Executing an immutable 10-command allowlist over SSH/Docker, evaluating findings via deterministic regex parsers, and using a deterministic prioritization table with optional LLM enrichment for blast-radius context. <i>Result:</i> 100% auditable, strictly safe, zero-drift compliance.", body_style))

    story.append(Spacer(1, 6))

    # =========================================================================
    # 5. SOLUTION EXPLANATION & HOW IT WORKS
    # =========================================================================
    story.append(Paragraph("4. Detailed Solution Architecture & Execution Pipeline", h1_style))
    story.append(Paragraph(
        "The system operates as a 4-stage sequential, immutable pipeline:",
        body_style
    ))

    pipeline_data = [
        ["Stage", "Pipeline Component", "Operational Details"],
        ["1. Collect", "Immutable Collector", "Executes 10 allowlisted read-only commands via SSH, Docker Exec, or Local transport. Validates tokens to block shell escapes."],
        ["2. Evaluate", "Deterministic Rule Engine", "Applies strict regex matching to verify SSH config, permissions, password policies, firewall status, and automatic updates."],
        ["3. Prioritize", "Risk & Blast Radius Engine", "Ranks failures into priority tiers (P1-P9). Attaches operational risk warnings (e.g. administrative lockout warnings for SSH)."],
        ["4. Output", "Multi-Format Exporter & Diff", "Generates copy-paste bash remediation playbooks, JSON schemas, Markdown runbooks, and differential re-audit reports."]
    ]
    pipeline_table = Table(pipeline_data, colWidths=[70, 130, 304])
    pipeline_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#4338ca")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(pipeline_table)
    story.append(Spacer(1, 10))

    # =========================================================================
    # 6. FLOWCHART & WORKFLOW VISUALIZATION
    # =========================================================================
    story.append(Paragraph("5. End-to-End Workflow Flowchart", h1_style))
    
    flowchart_text = """
    ┌─────────────────────────────────────────────────────────────────────────┐
    │                       1. TARGET INITIALIZATION                          │
    │        [Docker Exec (Socket)]  OR  [Remote SSH (Paramiko)]  OR  [Local] │
    └────────────────────────────────────┬────────────────────────────────────┘
                                         │
                                         ▼
    ┌─────────────────────────────────────────────────────────────────────────┐
    │                 2. STRICTLY READ-ONLY ALLOWLIST COLLECTOR               │
    │  Executes 10 Immutable Token Vectors (sshd -T, stat, ufw, awk, grep...) │
    │  Enforces Zero Mutation (Blocks >, |, ;, rm, kill, systemctl restart)   │
    └────────────────────────────────────┬────────────────────────────────────┘
                                         │ Raw CommandResult Outputs
                                         ▼
    ┌─────────────────────────────────────────────────────────────────────────┐
    │                 3. DETERMINISTIC CIS RULE ENGINE                        │
    │  Applies Regex Parsers -> Emits Structured PASS, FAIL, UNKNOWN Verdicts │
    └────────────────────────────────────┬────────────────────────────────────┘
                                         │ Structured Findings List
                                         ▼
    ┌─────────────────────────────────────────────────────────────────────────┐
    │                 4. PRIORITIZER & REMEDIATION ENGINE                     │
    │  Deterministic Tier Ranking (P1-P9) + Blast Radius Risk Context         │
    │  Generates Verbatim-Grounded Copy-Paste Bash Remediation Playbook       │
    └────────────────────────────────────┬────────────────────────────────────┘
                                         │
                    ┌────────────────────┴────────────────────┐
                    ▼                                         ▼
    ┌─────────────────────────────────┐     ┌─────────────────────────────────┐
    │  5A. REAL-TIME STREAM & WEB UI  │     │   5B. DIFFERENTIAL RE-AUDIT     │
    │  SSE Stream -> Live Terminal    │     │   Compare Baseline vs Re-Audit  │
    │  Compliance Gauge & Playbooks   │     │   Track Fixed vs Regressions    │
    └─────────────────────────────────┘     └─────────────────────────────────┘
    """
    story.append(Paragraph(flowchart_text.replace(" ", "&nbsp;").replace("\n", "<br/>"), code_style))
    story.append(Spacer(1, 6))

    # =========================================================================
    # 7. CIS RULES IMPLEMENTED
    # =========================================================================
    story.append(Paragraph("6. Implemented CIS Security Controls (Allowlist of 10)", h1_style))

    cis_rules_data = [
        ["Rule ID", "Control Title", "Allowlisted Command", "Compliance Target"],
        ["CIS-5.2.10", "SSH Root Login Disabled", "sshd -T", "PermitRootLogin no"],
        ["CIS-5.2.11", "SSH Password Auth Disabled", "sshd -T", "PasswordAuthentication no"],
        ["CIS-6.1.2", "/etc/passwd Perms & Ownership", "stat -c \"%a %u %g %n\" /etc/passwd", "Permissions <= 0644, owned by root:root"],
        ["CIS-6.1.3", "/etc/shadow Perms & Ownership", "stat -c \"%a %u %g %n\" /etc/shadow", "Permissions <= 0640, owned by root:shadow"],
        ["CIS-5.4.1", "No Empty Password Fields", "awk -F: '($2==\"\"||$2==\"!\")' /etc/shadow", "Zero active accounts with empty password"],
        ["CIS-5.3.4", "Sudoers Requires Password", "grep -rnsI NOPASSWD /etc/sudoers*", "No active blanket NOPASSWD wildcards"],
        ["CIS-3.5.1", "Host Firewall Active", "ufw status", "Status: active (or active iptables rules)"],
        ["CIS-5.4.1.1", "Password Expiration Policy", "grep -E ^PASS_MAX_DAYS /etc/login.defs", "PASS_MAX_DAYS <= 90"],
        ["CIS-1.1.21", "No World-Writable Files", "find /etc /usr -xdev -perm -0002...", "Zero world-writable system files"],
        ["CIS-1.8.1", "Automatic Security Updates", "cat 20auto-upgrades", "Unattended-Upgrade \"1\" enabled"]
    ]
    cis_table = Table(cis_rules_data, colWidths=[65, 140, 145, 154])
    cis_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 7.5),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ('TOPPADDING', (0, 0), (-1, -1), 3.5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3.5),
    ]))
    story.append(cis_table)
    story.append(Spacer(1, 10))

    # =========================================================================
    # 8. ADVANTAGES VS DISADVANTAGES (TRADE-OFF ANALYSIS)
    # =========================================================================
    story.append(Paragraph("7. Advantages & Disadvantages (Trade-off Analysis)", h1_style))

    adv_dis_data = [
        ["Key Advantages (Strengths)", "Limitations & Disadvantages (Trade-offs)"],
        [
            Paragraph("• <b>Zero Mutation Guarantee:</b> Mathematical certainty that target servers are never modified during audit scans.<br/>"
                      "• <b>Auditable Evidence Grounding:</b> Every failed check quotes verbatim stdout lines captured from the host.<br/>"
                      "• <b>Zero-Drift Invariant:</b> Identical inputs yield 100% identical outputs and priority rankings across runs.<br/>"
                      "• <b>Copy-Paste Remediation:</b> Provides exact bash commands ordered by risk and blast radius.<br/>"
                      "• <b>Differential Engine:</b> Automatically compares baseline vs post-fix audits to verify resolved issues.<br/>"
                      "• <b>Enterprise Scale:</b> Built-in dataset and browser supporting 1,000-node cloud fleets.", body_style),
            Paragraph("• <b>Unprivileged Shadow Access:</b> Reading /etc/shadow requires root or sudo privileges. Non-root audits emit safe UNKNOWN verdicts.<br/>"
                      "• <b>Distribution Specifics:</b> Current rules focus on Debian/Ubuntu (UFW, apt). RedHat/CentOS firewalld require expansion.<br/>"
                      "• <b>No Automated Fix Execution:</b> Playbooks must be reviewed and executed by human operators (by safety design).<br/>"
                      "• <b>Network Latency:</b> Running across thousands of remote SSH hosts sequentially requires orchestrator parallelization.", body_style)
        ]
    ]
    adv_table = Table(adv_dis_data, colWidths=[252, 252])
    adv_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, 0), colors.HexColor("#065f46")),
        ('BACKGROUND', (1, 0), (1, 0), colors.HexColor("#991b1b")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))
    story.append(adv_table)
    story.append(Spacer(1, 10))

    # =========================================================================
    # 9. STEP-BY-STEP EXECUTION GUIDE
    # =========================================================================
    story.append(Paragraph("8. Step-by-Step Execution & Deployment Guide", h1_style))
    
    story.append(Paragraph("<b>1. Start Web Dashboard & Streaming Engine:</b>", body_style))
    story.append(Paragraph("python3 web_app.py --port 8080<br/># Access Web Dashboard at http://localhost:8080", code_style))

    story.append(Paragraph("<b>2. Run Full Test Suite (15 Invariant Tests):</b>", body_style))
    story.append(Paragraph("pytest -v", code_style))

    story.append(Paragraph("<b>3. Execute End-to-End Simulation & Differential Demo:</b>", body_style))
    story.append(Paragraph("python3 demo_audit.py", code_style))

    story.append(Paragraph("<b>4. 1-Click Multi-Container Linux Hosting:</b>", body_style))
    story.append(Paragraph("./scripts/deploy-linux.sh docker", code_style))

    story.append(Paragraph(
        "<b>Conclusion:</b> The CIS Audit Agent provides an automated, read-only, zero-drift compliance inspection "
        "and remediation framework for enterprise Linux infrastructure. By uniting immutable command collection, deterministic regex evaluation, "
        "evidence grounding, differential re-audit analytics, and an interactive real-time dashboard, it empowers DevSecOps teams to eliminate compliance drift with complete operational safety.",
        callout_style
    ))

    # Build the document
    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"[✓] Successfully generated Project PDF Report: {OUTPUT_PDF}")


if __name__ == "__main__":
    build_pdf()
