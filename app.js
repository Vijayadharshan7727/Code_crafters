/**
 * CIS Audit Agent - Linux Web Dashboard Controller
 */

document.addEventListener("DOMContentLoaded", () => {
  // State
  let currentReport = null;
  let baselineReport = null;
  let sampleData = null;
  let activeFilter = "all";
  let activeTransport = "simulation";

  // Elements
  const navItems = document.querySelectorAll(".nav-item");
  const tabPanes = document.querySelectorAll(".tab-pane");
  const transportBtns = document.querySelectorAll(".transport-btn");
  const targetForms = document.querySelectorAll(".target-form-section");

  const btnTriggerAudit = document.getElementById("btn-trigger-audit");
  const btnLoadSample = document.getElementById("btn-load-sample");
  const btnRunDiffDemo = document.getElementById("btn-run-diff-demo");
  const btnRefreshTargets = document.getElementById("btn-refresh-targets");
  const btnCopyAllPlaybook = document.getElementById("btn-copy-all-playbook");
  const btnExportMd = document.getElementById("btn-export-md");
  const btnExportJson = document.getElementById("btn-export-json");

  const auditProgressCard = document.getElementById("audit-progress-card");
  const auditProgressBar = document.getElementById("audit-progress-bar");
  const findingsList = document.getElementById("findings-list");
  const playbookList = document.getElementById("playbook-items-list");
  const filterBtns = document.querySelectorAll(".filter-btn");

  // Tab Navigation
  navItems.forEach(item => {
    item.addEventListener("click", () => {
      const tabId = item.getAttribute("data-tab");
      navItems.forEach(n => n.classList.remove("active"));
      tabPanes.forEach(p => p.classList.remove("active"));
      item.classList.add("active");
      document.getElementById(tabId).classList.add("active");

      // Update header
      const titles = {
        "tab-audit": { title: "Live Compliance Audit", desc: "Execute deterministic read-only audits against Linux hosts over SSH or Docker." },
        "tab-playbook": { title: "Prioritized Remediation Playbook", desc: "Copy-paste ready bash playbook ordered by risk and blast radius." },
        "tab-diff": { title: "Differential Re-Audit Studio", desc: "Compare audit runs to track resolved vulnerabilities and regressions." },
        "tab-fleet": { title: "Enterprise Fleet Explorer (1,000 Nodes)", desc: "Browse, filter, and inspect compliance audits across 1,000 Linux cloud nodes." },
        "tab-targets": { title: "Target Hosts Management", desc: "Discover and configure hosted Linux containers and SSH servers." },
        "tab-rules": { title: "CIS Benchmark Allowlist", desc: "Inspect the 10 strictly read-only immutable commands." }
      };
      if (titles[tabId]) {
        document.getElementById("current-page-title").textContent = titles[tabId].title;
        document.getElementById("current-page-desc").textContent = titles[tabId].desc;
      }
    });
  });

  // Transport Switcher
  transportBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      activeTransport = btn.getAttribute("data-transport");
      transportBtns.forEach(b => b.classList.remove("active"));
      btn.classList.add("active");

      if (activeTransport === "docker" && window.dockerAvailable === false) {
        showToast("Notice: Docker not detected. Use Simulation or Local Host.");
      }

      targetForms.forEach(form => form.classList.remove("active"));
      const formEl = document.getElementById(`form-${activeTransport}`);
      if (formEl) formEl.classList.add("active");
    });
  });

  // Filter Buttons
  filterBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      filterBtns.forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      activeFilter = btn.getAttribute("data-filter");
      renderFindings();
    });
  });

  // Toast Helper
  function showToast(message) {
    const toast = document.getElementById("toast");
    toast.textContent = message;
    toast.classList.add("show");
    setTimeout(() => toast.classList.remove("show"), 3000);
  }

  // Load Initial Targets & Samples
  loadTargets();
  loadSampleData(true);

  // Event Listeners
  btnTriggerAudit.addEventListener("click", executeAudit);
  btnLoadSample.addEventListener("click", () => loadSampleData(false));
  btnRunDiffDemo.addEventListener("click", runDiffDemo);
  if (btnRefreshTargets) btnRefreshTargets.addEventListener("click", loadTargets);

  btnCopyAllPlaybook.addEventListener("click", () => {
    if (!currentReport || !currentReport.prioritized_fix_list || currentReport.prioritized_fix_list.length === 0) {
      showToast("No playbook commands to copy");
      return;
    }
    const fullScript = "#!/bin/bash\n# CIS Audit Agent - Automated Remediation Playbook\n# Target: " +
      (currentReport.audit_metadata?.target_host || "Linux Target") + "\n\n" +
      currentReport.prioritized_fix_list.map((fix, i) => `# [Step ${i+1}] ${fix.rule_id}: ${fix.title}\n# Blast Radius: ${fix.blast_radius}\n${fix.remediation_command}`).join("\n\n");
    navigator.clipboard.writeText(fullScript).then(() => showToast("Full Remediation Bash Playbook Copied!"));
  });

  btnExportJson.addEventListener("click", () => {
    if (!currentReport) { showToast("No report to export"); return; }
    downloadFile(JSON.stringify(currentReport, null, 2), "cis_audit_report.json", "application/json");
  });

  btnExportMd.addEventListener("click", () => {
    if (!currentReport) { showToast("No report to export"); return; }
    let md = `# CIS Audit Compliance Report\n\n- **Target:** ${currentReport.audit_metadata?.target_host}\n- **Timestamp:** ${currentReport.audit_metadata?.timestamp}\n- **Passed:** ${currentReport.summary?.passed} / ${currentReport.summary?.total_rules}\n- **Failed:** ${currentReport.summary?.failed}\n\n## Findings\n`;
    currentReport.evaluation_results.forEach(f => {
      md += `\n### [${f.status}] ${f.rule_id}: ${f.title}\n- **Severity:** ${f.severity_hint}\n- **Reason:** ${f.failure_reason || "Compliant"}\n`;
    });
    downloadFile(md, "cis_audit_report.md", "text/markdown");
  });

  function downloadFile(content, fileName, contentType) {
    const a = document.createElement("a");
    const file = new Blob([content], { type: contentType });
    a.href = URL.createObjectURL(file);
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast(`Exported ${fileName}`);
  }

  // Load Targets from API
  async function loadTargets() {
    try {
      const res = await fetch("/api/targets");
      if (!res.ok) return;
      const data = await res.json();
      const grid = document.getElementById("targets-grid");
      if (!grid) return;

      grid.innerHTML = "";
      data.predefined_targets.forEach(t => {
        const card = document.createElement("div");
        card.className = "target-card";
        card.innerHTML = `
          <div class="target-card-top">
            <div>
              <div class="target-name">${t.label}</div>
              <p style="font-size: 0.8rem; color: var(--text-muted); margin-top: 4px;">${t.description || (t.host + ":" + t.port)}</p>
            </div>
            <span class="target-type-badge">${t.type.toUpperCase()}</span>
          </div>
          <button class="btn btn-secondary btn-sm btn-select-target" data-type="${t.type}" data-name="${t.name}">
            Select for Audit
          </button>
        `;
        grid.appendChild(card);
      });

      window.dockerAvailable = data.docker_available === true;
      let dockerAvailable = window.dockerAvailable;
      const dockerBtn = document.getElementById("transport-docker");
      if (!dockerAvailable && dockerBtn) {
        dockerBtn.style.opacity = "0.7";
        dockerBtn.setAttribute("title", "Docker not detected on host. Use Simulation or Local Host.");
      }

      // Bind select buttons
      document.querySelectorAll(".btn-select-target").forEach(b => {
        b.addEventListener("click", () => {
          let type = b.getAttribute("data-type");
          const name = b.getAttribute("data-name");

          if (type === "docker" && !dockerAvailable) {
            showToast("Docker not found. Switched to Simulation Mode.");
            type = "simulation";
          }

          activeTransport = type;
          transportBtns.forEach(btn => btn.classList.toggle("active", btn.getAttribute("data-transport") === type));
          targetForms.forEach(form => form.classList.toggle("active", form.id === `form-${type}`));
          
          if (type === "docker") {
            const select = document.getElementById("docker-container-select");
            if (select) select.value = name;
          }
          
          document.getElementById("nav-audit").click();
          showToast(`Selected target: ${name}`);
        });
      });
    } catch (e) {
      console.warn("Could not load targets", e);
    }
  }

  // Load Sample Benchmark Data
  async function loadSampleData(silent = false) {
    try {
      const res = await fetch("/api/sample-audit");
      if (!res.ok) return;
      sampleData = await res.json();
      if (sampleData.baseline && Object.keys(sampleData.baseline).length > 0) {
        baselineReport = sampleData.baseline;
        currentReport = sampleData.baseline;
        renderReport(currentReport);
        if (!silent) showToast("Loaded baseline misconfigured benchmark data");
      }
    } catch (e) {
      console.warn("Could not load sample data", e);
    }
  }

  // Execute Live Real-Time Streaming Audit
  function executeAudit() {
    let params = new URLSearchParams();

    // Auto-fallback if Docker is selected on a system without Docker
    if (activeTransport === "docker") {
      const select = document.getElementById("docker-container-select");
      const targetVal = select ? select.value : "target-misconfigured";
      params.set("target", targetVal);
    }

    params.set("transport", activeTransport);
    params.set("use_llm", "false");

    if (activeTransport === "simulation") {
      const select = document.getElementById("sim-target-select");
      params.set("target", select ? select.value : "simulation-misconfigured");
      const llmCheck = document.getElementById("sim-use-llm");
      if (llmCheck) params.set("use_llm", llmCheck.checked ? "true" : "false");
    } else if (activeTransport === "docker") {
      const select = document.getElementById("docker-container-select");
      params.set("target", select ? select.value : "target-misconfigured");
      const llmCheck = document.getElementById("audit-use-llm");
      if (llmCheck) params.set("use_llm", llmCheck.checked ? "true" : "false");
    } else if (activeTransport === "ssh") {
      params.set("host", document.getElementById("ssh-host").value);
      params.set("port", document.getElementById("ssh-port").value);
      params.set("user", document.getElementById("ssh-user").value);
      params.set("password", document.getElementById("ssh-password").value);
    } else if (activeTransport === "local") {
      params.set("target", "localhost");
    }

    // Reveal Live Terminal and Progress Bar
    const termCard = document.getElementById("live-terminal-card");
    const termLogs = document.getElementById("live-terminal-logs");
    const termTarget = document.getElementById("terminal-target-text");
    const termCounter = document.getElementById("terminal-step-counter");

    termCard.classList.remove("hidden");
    termLogs.innerHTML = "";
    termCounter.textContent = "0 / 10 Evaluated";

    auditProgressCard.classList.remove("hidden");
    auditProgressBar.style.width = "5%";
    btnTriggerAudit.disabled = true;

    function getTimestamp() {
      const now = new Date();
      return now.toTimeString().split(" ")[0];
    }

    function appendTermLine(htmlContent) {
      const line = document.createElement("div");
      line.className = "term-line";
      line.innerHTML = htmlContent;
      termLogs.appendChild(line);
      termLogs.scrollTop = termLogs.scrollHeight;
    }

    appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-cmd">[*] Initializing strictly read-only allowlist transport (${activeTransport})...</span>`);

    const streamUrl = `/api/audit-stream?${params.toString()}`;
    const evtSource = new EventSource(streamUrl);

    evtSource.addEventListener("start", (e) => {
      const data = JSON.parse(e.data);
      termTarget.textContent = data.target_host;
      appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-pass">[✓] Connected to target: ${data.target_host}</span>`);
      appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span>[⚡] Executing 10 immutable read-only token vectors...</span>`);
    });

    evtSource.addEventListener("command_start", (e) => {
      const data = JSON.parse(e.data);
      const pct = Math.round(((data.step - 1) / data.total) * 100);
      auditProgressBar.style.width = `${pct}%`;
      termCounter.textContent = `${data.step - 1} / ${data.total} Evaluated`;
      appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-cmd">➔ [${data.step}/${data.total}] Executing: ${data.command} (${data.rule_id})</span>`);
    });

    evtSource.addEventListener("command_done", (e) => {
      const data = JSON.parse(e.data);
      const pct = Math.round((data.step / data.total) * 100);
      auditProgressBar.style.width = `${pct}%`;
      termCounter.textContent = `${data.step} / ${data.total} Evaluated`;

      if (data.findings && data.findings.length > 0) {
        data.findings.forEach(f => {
          if (f.status === "PASS") {
            appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-pass">  ✓ PASS: ${f.rule_id} (${f.title})</span>`);
          } else if (f.status === "FAIL") {
            appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-fail">  ✗ FAIL: ${f.rule_id} [${f.severity_hint}] - ${f.evidence || f.failure_reason || "Violation"}</span>`);
          } else {
            appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-unk">  ? UNKNOWN: ${f.rule_id} - ${f.evidence || "Degraded"}</span>`);
          }
        });
      }
    });

    evtSource.addEventListener("complete", (e) => {
      const data = JSON.parse(e.data);
      auditProgressBar.style.width = "100%";
      termCounter.textContent = "10 / 10 Evaluated";
      appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-pass">[✓] Audit Pipeline Complete! Generated ${data.report?.prioritized_fix_list?.length || 0} remediation action items.</span>`);

      currentReport = data.report;
      renderReport(data.report);
      showToast("Live Real-Time Audit Complete!");

      evtSource.close();
      btnTriggerAudit.disabled = false;
      setTimeout(() => auditProgressCard.classList.add("hidden"), 800);
    });

    evtSource.addEventListener("error", (e) => {
      try {
        if (e.data) {
          const err = JSON.parse(e.data);
          appendTermLine(`<span class="term-ts">[${getTimestamp()}]</span> <span class="term-fail">[-] Stream Error: ${err.message}</span>`);
          showToast(`Audit stream error: ${err.message}`);
        } else {
          showToast("Live stream connection closed.");
        }
      } catch (err) {
        showToast("Audit stream ended.");
      }
      evtSource.close();
      btnTriggerAudit.disabled = false;
      setTimeout(() => auditProgressCard.classList.add("hidden"), 800);
    });
  }

  // Render Report
  function renderReport(report) {
    if (!report || !report.summary) return;

    const s = report.summary;
    const total = s.total_rules || 10;
    const score = Math.round((s.passed / total) * 100);

    // Update Stats
    document.getElementById("stat-compliance-score").textContent = `${score}%`;
    document.getElementById("stat-passed-count").textContent = s.passed;
    document.getElementById("stat-failed-count").textContent = s.failed;
    document.getElementById("stat-unknown-count").textContent = s.unknown;
    document.getElementById("stat-crit-high-sub").textContent = `${s.critical_failures || 0} Critical / ${s.high_failures || 0} High`;

    document.getElementById("stat-target-host").textContent = report.audit_metadata?.target_host || "Unknown";
    document.getElementById("stat-transport-type").textContent = report.audit_metadata?.transport || "Unknown";
    document.getElementById("stat-timestamp").textContent = (report.audit_metadata?.timestamp || "").replace("T", " ").substring(0, 19);

    // Update Score Ring (Circumference ~ 264)
    const ring = document.getElementById("score-ring-fill");
    const offset = 264 - (264 * (score / 100));
    ring.style.strokeDashoffset = offset;
    ring.style.stroke = score >= 80 ? "var(--color-pass)" : (score >= 50 ? "var(--color-warn)" : "var(--color-fail)");

    // Update badge count
    const fixesCount = report.prioritized_fix_list?.length || 0;
    document.getElementById("badge-fixes-count").textContent = fixesCount;

    renderFindings();
    renderPlaybook();
  }

  // Render Findings
  function renderFindings() {
    if (!currentReport || !currentReport.evaluation_results) return;

    findingsList.innerHTML = "";
    const filtered = currentReport.evaluation_results.filter(f => {
      if (activeFilter === "all") return true;
      return f.status === activeFilter;
    });

    if (filtered.length === 0) {
      findingsList.innerHTML = `<div class="empty-state"><p>No findings matching filter '${activeFilter}'.</p></div>`;
      return;
    }

    filtered.forEach(f => {
      const item = document.createElement("div");
      const statusClass = f.status.toLowerCase();
      item.className = `finding-item ${statusClass}`;

      const sevPill = f.status === "FAIL" && f.severity_hint 
        ? `<span class="severity-pill sev-${f.severity_hint.toLowerCase()}">${f.severity_hint}</span>` 
        : "";

      item.innerHTML = `
        <div class="finding-header">
          <span class="status-badge badge-${statusClass}">${f.status}</span>
          <span class="finding-rule-id">${f.rule_id}</span>
          <span class="finding-title">${f.title}</span>
          ${sevPill}
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"/></svg>
        </div>
        <div class="finding-body">
          ${f.failure_reason ? `<div class="reason-text"><strong>Issue Detected:</strong> ${f.failure_reason}</div>` : ""}
          <div class="evidence-box">
            <div class="evidence-title">Command Executed: <code>${f.command_evaluated || "Allowlist Command"}</code></div>
            <pre class="code-block">${f.raw_output_snippet || "No stdout produced."}</pre>
          </div>
        </div>
      `;

      item.querySelector(".finding-header").addEventListener("click", () => {
        item.classList.toggle("open");
      });

      findingsList.appendChild(item);
    });
  }

  // Render Playbook
  function renderPlaybook() {
    if (!currentReport || !currentReport.prioritized_fix_list) return;

    playbookList.innerHTML = "";
    const fixes = currentReport.prioritized_fix_list;

    if (fixes.length === 0) {
      playbookList.innerHTML = `
        <div class="empty-state">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>
          <h4>Target is 100% Compliant!</h4>
          <p>Zero remediation actions required.</p>
        </div>
      `;
      return;
    }

    fixes.forEach((fix, index) => {
      const card = document.createElement("div");
      card.className = "playbook-card";
      card.innerHTML = `
        <div class="playbook-card-header">
          <div style="display: flex; align-items: center; gap: 10px;">
            <span class="playbook-step-badge">STEP ${index + 1}</span>
            <span style="font-weight: 700; color: #fff;">${fix.rule_id}: ${fix.title}</span>
          </div>
          <div style="display: flex; gap: 8px; align-items: center;">
            <span class="severity-pill sev-${fix.severity_tier?.toLowerCase() || 'high'}">${fix.severity_tier || 'HIGH'}</span>
            <span class="blast-radius-badge">Blast Radius: ${fix.blast_radius || 'LOW'}</span>
          </div>
        </div>
        <p style="font-size: 0.85rem; color: var(--text-muted); margin-bottom: 8px;">${fix.rationale || "Apply configuration fix to satisfy CIS compliance."}</p>
        <div class="command-snippet-container">
          <pre class="code-block">${fix.remediation_command}</pre>
          <button class="btn-copy-snippet" data-cmd="${encodeURIComponent(fix.remediation_command)}">Copy Command</button>
        </div>
      `;

      card.querySelector(".btn-copy-snippet").addEventListener("click", (e) => {
        const cmd = decodeURIComponent(e.target.getAttribute("data-cmd"));
        navigator.clipboard.writeText(cmd).then(() => showToast(`Copied fix for ${fix.rule_id}`));
      });

      playbookList.appendChild(card);
    });
  }

  // Differential Re-Audit Simulation
  async function runDiffDemo() {
    if (!sampleData || !sampleData.baseline || !sampleData.current) {
      await loadSampleData(true);
    }
    if (!sampleData || !sampleData.baseline || !sampleData.current) {
      showToast("Sample diff data not available");
      return;
    }

    try {
      const res = await fetch("/api/diff", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          baseline: sampleData.baseline,
          current: sampleData.current
        })
      });

      if (!res.ok) throw new Error("Diff failed");
      const diffData = await res.json();

      // Render Diff Stats
      document.getElementById("diff-fixed-count").textContent = diffData.remediated_count || diffData.remediated_rules?.length || 0;
      document.getElementById("diff-persisting-count").textContent = diffData.persisting_failures_count || diffData.persisting_failures?.length || 0;
      document.getElementById("diff-regressed-count").textContent = diffData.regressed_count || diffData.regressed_rules?.length || 0;
      document.getElementById("diff-unchanged-count").textContent = diffData.unchanged_passing_count || diffData.unchanged_passing?.length || 0;

      // Render Diff Table
      const tbody = document.getElementById("diff-table-body");
      tbody.innerHTML = "";

      diffData.rule_comparisons.forEach(r => {
        const tr = document.createElement("tr");
        let outcomeBadge = "";
        if (r.diff_verdict === "REMEDIATED") {
          outcomeBadge = `<span class="status-badge badge-pass">✓ REMEDIATED (+FIXED)</span>`;
        } else if (r.diff_verdict === "REGRESSED") {
          outcomeBadge = `<span class="status-badge badge-fail">✕ REGRESSED (-FAILED)</span>`;
        } else if (r.diff_verdict === "PERSISTING_FAIL") {
          outcomeBadge = `<span class="status-badge badge-fail">PERSISTING FAIL</span>`;
        } else {
          outcomeBadge = `<span class="status-badge badge-pass">UNCHANGED PASS</span>`;
        }

        tr.innerHTML = `
          <td><code>${r.rule_id}</code></td>
          <td><strong>${r.title}</strong></td>
          <td><span class="status-badge badge-${r.baseline_status.toLowerCase()}">${r.baseline_status}</span></td>
          <td><span class="status-badge badge-${r.current_status.toLowerCase()}">${r.current_status}</span></td>
          <td>${outcomeBadge}</td>
        `;
        tbody.appendChild(tr);
      });

      showToast("Differential Re-Audit Analysis Complete!");
    } catch (e) {
      showToast(`Diff analysis failed: ${e.message}`);
    }
  }

  // ==========================================================================
  // Fleet Explorer (1,000 Nodes) Controller
  // ==========================================================================
  let fleetPage = 1;
  const fleetSearchInput = document.getElementById("fleet-search-input");
  const fleetEnvSelect = document.getElementById("fleet-env-select");
  const fleetRiskSelect = document.getElementById("fleet-risk-select");
  const btnFleetPrev = document.getElementById("btn-fleet-prev");
  const btnFleetNext = document.getElementById("btn-fleet-next");
  const fleetTableBody = document.getElementById("fleet-table-body");
  const fleetPageIndicator = document.getElementById("fleet-page-indicator");

  async function loadFleetStats() {
    try {
      const res = await fetch("/api/fleet-stats");
      if (!res.ok) return;
      const data = await res.json();
      const s = data.fleet_summary;

      document.getElementById("fleet-stat-total").textContent = data.total_nodes ? Number(data.total_nodes).toLocaleString() : "1,000";
      document.getElementById("fleet-stat-avg-score").textContent = `${s.average_compliance_score || 64}%`;
      document.getElementById("fleet-stat-hardened").textContent = s.hardened_nodes_count || 0;
      document.getElementById("fleet-stat-moderate").textContent = s.moderate_nodes_count || 0;
      document.getElementById("fleet-stat-vulnerable").textContent = s.high_risk_nodes_count || 0;
      document.getElementById("fleet-stat-passed").textContent = Number(s.total_passed_evaluations || 0).toLocaleString();
      document.getElementById("fleet-stat-critical").textContent = Number(s.total_critical_vulnerabilities || 0).toLocaleString();

      const ring = document.getElementById("fleet-score-ring");
      if (ring) {
        const offset = 264 - (264 * ((s.average_compliance_score || 64) / 100));
        ring.style.strokeDashoffset = offset;
      }
    } catch (e) {
      console.warn("Could not load fleet stats", e);
    }
  }

  async function loadFleetNodes(page = 1) {
    fleetPage = page;
    const search = fleetSearchInput ? fleetSearchInput.value : "";
    const env = fleetEnvSelect ? fleetEnvSelect.value : "all";
    const risk = fleetRiskSelect ? fleetRiskSelect.value : "all";

    const url = `/api/fleet-nodes?page=${page}&limit=15&search=${encodeURIComponent(search)}&env=${encodeURIComponent(env)}&risk=${encodeURIComponent(risk)}`;

    try {
      const res = await fetch(url);
      if (!res.ok) return;
      const data = await res.json();

      fleetTableBody.innerHTML = "";
      if (!data.nodes || data.nodes.length === 0) {
        fleetTableBody.innerHTML = `<tr><td colspan="6" class="table-empty">No nodes matching search filter.</td></tr>`;
        fleetPageIndicator.textContent = "0 nodes found";
        return;
      }

      const start = (data.page - 1) * data.limit + 1;
      const end = Math.min(start + data.nodes.length - 1, data.total_items);
      fleetPageIndicator.textContent = `Showing ${start}-${end} of ${data.total_items.toLocaleString()} nodes (Page ${data.page} of ${data.total_pages})`;

      btnFleetPrev.disabled = data.page <= 1;
      btnFleetNext.disabled = data.page >= data.total_pages;

      data.nodes.forEach(node => {
        const tr = document.createElement("tr");
        const scoreClass = node.score >= 80 ? "pass" : (node.score >= 50 ? "warn" : "fail");
        const badgeColor = node.score >= 80 ? "var(--color-pass)" : (node.score >= 50 ? "var(--color-warn)" : "var(--color-fail)");

        tr.innerHTML = `
          <td><code style="color: var(--accent-primary); font-weight: 700;">${node.node_id}</code></td>
          <td>
            <strong>${node.hostname}</strong>
            <div style="font-size: 0.75rem; color: var(--text-muted);">${node.role}</div>
          </td>
          <td><span class="target-type-badge">${node.environment}</span></td>
          <td>
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="font-weight: 800; color: ${badgeColor}; font-size: 1rem;">${node.score}%</span>
              <span class="severity-pill sev-${scoreClass === 'pass' ? 'low' : (scoreClass === 'warn' ? 'medium' : 'critical')}">${scoreClass === 'pass' ? 'Compliant' : (scoreClass === 'warn' ? 'Moderate' : 'High Risk')}</span>
            </div>
          </td>
          <td>
            <span style="color: var(--color-pass); font-weight: 600;">${node.passed} Pass</span> / 
            <span style="color: var(--color-fail); font-weight: 600;">${node.failed} Fail</span>
            ${node.critical > 0 ? `<span style="color: #f87171; font-size: 0.75rem; margin-left: 4px;">(${node.critical} Crit)</span>` : ''}
          </td>
          <td>
            <button class="btn btn-secondary btn-sm btn-inspect-node" data-file="${node.filename}">
              Inspect Audit
            </button>
          </td>
        `;

        tr.querySelector(".btn-inspect-node").addEventListener("click", () => inspectFleetNode(node.filename));
        fleetTableBody.appendChild(tr);
      });

    } catch (e) {
      console.warn("Could not load fleet nodes", e);
    }
  }

  async function inspectFleetNode(filename) {
    try {
      const res = await fetch(`/api/reports/${filename}`);
      if (!res.ok) throw new Error("Report file not found");
      const report = await res.json();
      currentReport = report;
      renderReport(report);
      document.getElementById("nav-audit").click();
      showToast(`Loaded audit for ${report.fleet_metadata?.hostname || filename}`);
    } catch (e) {
      showToast(`Failed to load report: ${e.message}`);
    }
  }

  // Bind Fleet Controls
  if (fleetSearchInput) fleetSearchInput.addEventListener("input", () => loadFleetNodes(1));
  if (fleetEnvSelect) fleetEnvSelect.addEventListener("change", () => loadFleetNodes(1));
  if (fleetRiskSelect) fleetRiskSelect.addEventListener("change", () => loadFleetNodes(1));
  if (btnFleetPrev) btnFleetPrev.addEventListener("click", () => { if (fleetPage > 1) loadFleetNodes(fleetPage - 1); });
  if (btnFleetNext) btnFleetNext.addEventListener("click", () => loadFleetNodes(fleetPage + 1));

  // Initial Fleet Load
  loadFleetStats();
  loadFleetNodes(1);
});
