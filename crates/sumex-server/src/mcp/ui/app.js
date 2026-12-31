"use strict";

(() => {
  // Stored strictly in page memory; never persisted to Web Storage, cookies, or URLs.
  let bearerToken = "";
  let activeRunId = "";
  let streamAbort = null;
  let streamTimer = null;
  let streamDetailTimer = null;
  let streamDetailInFlight = false;
  let streamDetailPending = false;
  let streamUserStopped = false;
  let streamRunId = "";
  let streamAttempt = 0;
  let logAbort = null;
  let logRequestSeq = 0;

  const SSE_RETRY_DELAYS_MS = [1000, 2000, 4000, 8000];
  const mainContent = document.getElementById("main-content");
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  const authForm = document.getElementById("auth-form");
  const tokenInput = document.getElementById("bearer-token");
  const clearTokenBtn = document.getElementById("clear-token");
  const authStatus = document.getElementById("auth-status");
  const refreshAllBtn = document.getElementById("refresh-all");
  const statusBanner = document.getElementById("status-banner");
  const errorBanner = document.getElementById("error-banner");

  const runsFilterForm = document.getElementById("runs-filter-form");
  const filterRepoInput = document.getElementById("filter-repo");
  const filterStateSelect = document.getElementById("filter-state");
  const runsTbody = document.getElementById("runs-tbody");
  const runsEmpty = document.getElementById("runs-empty");

  const runLookupForm = document.getElementById("run-lookup-form");
  const lookupRunInput = document.getElementById("lookup-run-id");
  const streamToggleBtn = document.getElementById("stream-toggle");
  const runSummary = document.getElementById("run-summary");
  const runPolicy = document.getElementById("run-policy");
  const runProvenance = document.getElementById("run-provenance");
  const runEvals = document.getElementById("run-evals");
  const stepsTbody = document.getElementById("steps-tbody");
  const stepsEmpty = document.getElementById("steps-empty");
  const diagnosticsList = document.getElementById("diagnostics-list");
  const logMeta = document.getElementById("log-meta");
  const logViewer = document.getElementById("log-viewer");

  const finopsMetrics = document.getElementById("finops-metrics");
  const finopsRepoTbody = document.getElementById("finops-repo-tbody");
  const finopsEmpty = document.getElementById("finops-empty");
  const clusterSummary = document.getElementById("cluster-summary");
  const clusterTbody = document.getElementById("cluster-tbody");
  const clusterEmpty = document.getElementById("cluster-empty");
  const queueSummary = document.getElementById("queue-summary");
  const queueTbody = document.getElementById("queue-tbody");
  const queueEmpty = document.getElementById("queue-empty");

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearBanner(node) {
    node.textContent = "";
    node.hidden = true;
  }

  function setStatus(message) {
    clearBanner(errorBanner);
    statusBanner.textContent = message;
    statusBanner.hidden = !message;
  }

  function setError(message) {
    clearBanner(statusBanner);
    errorBanner.textContent = message;
    errorBanner.hidden = !message;
  }

  function updateAuthStatus() {
    if (bearerToken) {
      authStatus.textContent = "Token active";
      clearTokenBtn.hidden = false;
    } else {
      authStatus.textContent = "No token";
      clearTokenBtn.hidden = true;
    }
  }

  function authHeaders(accept) {
    const headers = new Headers();
    if (accept) headers.set("Accept", accept);
    if (bearerToken) headers.set("Authorization", "Bearer " + bearerToken);
    return headers;
  }

  function httpError(message, status) {
    const err = new Error(message);
    err.status = status;
    return err;
  }

  async function apiGetJson(url, signal) {
    const resp = await fetch(url, {
      method: "GET",
      headers: authHeaders("application/json"),
      cache: "no-store",
      credentials: "same-origin",
      signal,
    });
    if (resp.status === 401) {
      tokenInput.focus();
      throw httpError(
        "Unauthorized (401). Enter a valid Bearer token above and click Apply.",
        401,
      );
    }
    if (resp.status === 404) {
      throw httpError("Resource not found (404): " + url, 404);
    }
    if (resp.status === 429) {
      throw httpError("Rate limited (429): wait briefly and retry " + url, 429);
    }
    if (!resp.ok) {
      throw httpError("Request failed (" + resp.status + "): " + url, resp.status);
    }
    return resp.json();
  }

  function isTerminalRunState(state) {
    const up = String(state || "").toUpperCase();
    return (
      up === "PASSED" ||
      up === "FAILED" ||
      up === "BLOCKED_BY_POLICY" ||
      up === "CANCELLED"
    );
  }

  function badgeClass(state) {
    const up = String(state || "").toUpperCase();
    if (
      up === "PASSED" ||
      up === "AUTO_MERGE" ||
      up === "HEALTHY" ||
      up === "READY" ||
      up === "MERGED" ||
      up === "PASSED_WAITING_HEAD" ||
      up === "PASSEDWAITINGHEAD"
    ) {
      return "badge badge-ok";
    }
    if (
      up === "FAILED" ||
      up === "BLOCKED_BY_POLICY" ||
      up === "CRITICAL" ||
      up === "SHEDDING" ||
      up === "UNHEALTHY" ||
      up === "REJECTED"
    ) {
      return "badge badge-err";
    }
    if (
      up === "RUNNING" ||
      up === "QUEUED" ||
      up === "PENDING" ||
      up === "SPECULATING" ||
      up === "BUSY"
    ) {
      return "badge badge-info";
    }
    if (up === "CANCELLED") {
      return "badge badge-muted";
    }
    if (up === "ADVISORY_FAILED") {
      return "badge badge-advisory";
    }
    return "badge badge-warn";
  }

  function deriveWorkerState(worker) {
    const eff = Number(worker.effective_slots ?? 0);
    const max = Number(worker.max_slots ?? 0);
    const inFlight = Number(worker.in_flight ?? 0);
    if (eff <= 0) return "SHEDDING";
    if (max > 0 && eff < max) return "THROTTLED";
    if (inFlight >= eff) return "BUSY";
    return "READY";
  }

  function appendStat(container, label, value) {
    const card = el("div", "stat-card");
    card.appendChild(el("p", "stat-label", label));
    card.appendChild(el("p", "stat-value", value));
    container.appendChild(card);
  }

  function formatTimestamp(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return "-";
    return new Date(n).toISOString().replace("T", " ").slice(0, 19) + "Z";
  }

  function selectTab(targetTab, moveFocus) {
    if (!targetTab) return;
    if (targetTab.id !== "tab-run-detail" && (streamAbort || streamTimer !== null)) {
      stopStream();
      setStatus("Live event stream paused after leaving Run Detail.");
    }
    tabs.forEach((tab, idx) => {
      const selected = tab === targetTab;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      tab.setAttribute("tabindex", selected ? "0" : "-1");
      const panel = panels[idx];
      if (panel) {
        if (selected) {
          panel.removeAttribute("hidden");
          panel.setAttribute("tabindex", "0");
        } else {
          panel.setAttribute("hidden", "until-found");
          panel.removeAttribute("tabindex");
        }
      }
    });
    if (moveFocus) targetTab.focus();
    targetTab.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => selectTab(tab, false));
    tab.addEventListener("keydown", (ev) => {
      let nextIdx = -1;
      if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (ev.key === "Home") nextIdx = 0;
      else if (ev.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx >= 0) {
        ev.preventDefault();
        selectTab(tabs[nextIdx], true);
      }
    });
    const panel = panels[idx];
    if (panel) {
      panel.addEventListener("beforematch", () => selectTab(tab, false));
    }
  });

  function clearStreamTimers() {
    if (streamTimer !== null) {
      window.clearTimeout(streamTimer);
      streamTimer = null;
    }
    if (streamDetailTimer !== null) {
      window.clearTimeout(streamDetailTimer);
      streamDetailTimer = null;
    }
    streamDetailPending = false;
  }

  function stopStream() {
    streamUserStopped = true;
    clearStreamTimers();
    if (streamAbort) {
      streamAbort.abort();
      streamAbort = null;
    }
    streamToggleBtn.textContent = "Stream Events";
  }

  function parseSseFrame(rawFrame) {
    let eventName = "message";
    const dataLines = [];
    for (const rawLine of rawFrame.split(/\r?\n/)) {
      if (!rawLine || rawLine.startsWith(":")) continue;
      const colonIdx = rawLine.indexOf(":");
      const field = colonIdx >= 0 ? rawLine.slice(0, colonIdx) : rawLine;
      let val = colonIdx >= 0 ? rawLine.slice(colonIdx + 1) : "";
      if (val.startsWith(" ")) val = val.slice(1);
      if (field === "event") eventName = val;
      else if (field === "data") dataLines.push(val);
    }
    if (dataLines.length === 0 && eventName === "message") return null;
    let payload = null;
    if (dataLines.length > 0) {
      const joined = dataLines.join("\n");
      try {
        payload = JSON.parse(joined);
      } catch {
        payload = joined;
      }
    }
    return { event: eventName, data: payload };
  }

  function scheduleStreamDetailRefresh(runId) {
    streamDetailPending = true;
    if (streamDetailTimer !== null) return;
    streamDetailTimer = window.setTimeout(async () => {
      streamDetailTimer = null;
      if (streamDetailInFlight || !streamDetailPending || runId !== activeRunId) return;
      streamDetailInFlight = true;
      streamDetailPending = false;
      try {
        await loadRunDetail(runId, false);
      } catch {
        // Transient refresh errors are surfaced on manual Refresh or terminal error.
      } finally {
        streamDetailInFlight = false;
        if (streamDetailPending && runId === activeRunId && !streamUserStopped) {
          scheduleStreamDetailRefresh(runId);
        }
      }
    }, 250);
  }

  async function handleSseFrame(runId, frameText) {
    const parsed = parseSseFrame(frameText);
    if (!parsed) return false;
    const evName = parsed.event;
    const d = parsed.data && typeof parsed.data === "object" ? parsed.data : {};
    if (evName === "run_completed") {
      clearStreamTimers();
      setStatus("Run completed: " + runId + (d.state ? " (" + String(d.state) + ")" : ""));
      await loadRunDetail(runId, false);
      stopStream();
      return true;
    }
    if (evName === "step_started") {
      setStatus("Live " + runId + ": step started " + String(d.step_id || ""));
      scheduleStreamDetailRefresh(runId);
    } else if (evName === "step_finished") {
      setStatus("Live " + runId + ": step finished " + String(d.step_id || ""));
      scheduleStreamDetailRefresh(runId);
    } else if (evName === "step_queued") {
      setStatus("Live " + runId + ": step queued " + String(d.step_id || ""));
      scheduleStreamDetailRefresh(runId);
    } else if (evName === "policy_evaluated") {
      setStatus("Live " + runId + ": policy evaluated (" + String(d.decision || "-") + ")");
      scheduleStreamDetailRefresh(runId);
    } else if (evName === "diagnostics_ready") {
      setStatus("Live " + runId + ": diagnostics ready for " + String(d.step_id || ""));
      scheduleStreamDetailRefresh(runId);
    }
    return false;
  }

  function scheduleStreamReconnect(runId) {
    if (streamUserStopped || runId !== activeRunId) return;
    if (streamAttempt >= SSE_RETRY_DELAYS_MS.length) {
      stopStream();
      setStatus("Live event stream ended after max retries. Click Refresh or Stream Events.");
      return;
    }
    const delay = SSE_RETRY_DELAYS_MS[streamAttempt];
    streamAttempt += 1;
    setStatus(
      "Event stream disconnected; reconnecting in " +
        String(Math.round(delay / 1000)) +
        "s (attempt " +
        String(streamAttempt) +
        "/" +
        String(SSE_RETRY_DELAYS_MS.length) +
        ")...",
    );
    streamTimer = window.setTimeout(() => {
      streamTimer = null;
      if (!streamUserStopped && runId === activeRunId) {
        startEventStream(runId, true);
      }
    }, delay);
  }

  async function startEventStream(runId, isRetry) {
    if (!isRetry) {
      stopStream();
      streamAttempt = 0;
    } else {
      clearStreamTimers();
      if (streamAbort) {
        streamAbort.abort();
        streamAbort = null;
      }
    }
    streamUserStopped = false;
    streamRunId = runId;
    streamAbort = new AbortController();
    const myAbort = streamAbort;
    streamToggleBtn.textContent = "Stop Stream";
    setStatus("Streaming live events for " + runId + "...");
    try {
      const resp = await fetch("/runs/" + encodeURIComponent(runId) + "/events", {
        method: "GET",
        headers: authHeaders("text/event-stream"),
        cache: "no-store",
        credentials: "same-origin",
        signal: myAbort.signal,
      });
      if (resp.status === 401) {
        tokenInput.focus();
        stopStream();
        setError("Unauthorized (401) opening event stream. Enter a valid Bearer token and click Apply.");
        return;
      }
      if (resp.status === 409) {
        stopStream();
        setStatus("No active live event stream for " + runId + " (409). Click Refresh to inspect stored state.");
        return;
      }
      if (resp.status === 429) {
        stopStream();
        setError("Event stream rate limit or connection cap reached (429). Wait briefly before retrying.");
        return;
      }
      if (!resp.ok || !resp.body) {
        throw new Error("Event stream failed (" + resp.status + ")");
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        buffer += decoder.decode(chunk.value, { stream: true });
        const parts = buffer.split(/\r?\n\r?\n/);
        buffer = parts.pop() || "";
        for (const frame of parts) {
          if (await handleSseFrame(runId, frame)) return;
        }
      }
      buffer += decoder.decode();
      if (buffer.trim()) {
        if (await handleSseFrame(runId, buffer)) return;
      }
      if (streamAbort === myAbort) {
        streamAbort = null;
        scheduleStreamReconnect(runId);
      }
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (streamRunId === runId && !streamUserStopped) {
        setError(err instanceof Error ? err.message : String(err));
        stopStream();
      }
    }
  }

  function renderRuns(data) {
    const runs = Array.isArray(data && data.runs) ? data.runs : [];
    const rows = [];
    for (const run of runs) {
      const tr = el("tr");
      const th = el("th");
      th.setAttribute("scope", "row");
      const openBtn = el("button", "", run.run_id || "-");
      openBtn.type = "button";
      openBtn.addEventListener("click", async () => {
        const id = String(run.run_id || "");
        clearBanner(errorBanner);
        try {
          await openRunDetail(id, true);
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        }
      });
      th.appendChild(openBtn);
      tr.appendChild(th);

      tr.appendChild(el("td", "", run.repo_id || "-"));
      const stateTd = el("td");
      stateTd.appendChild(el("span", badgeClass(run.state), run.state || "-"));
      tr.appendChild(stateTd);

      const policyText = [run.decision || "-", run.risk_level || ""].filter(Boolean).join(" / ");
      tr.appendChild(el("td", "", policyText));
      tr.appendChild(el("td", "", String(run.patch_to_feedback_ms || 0) + " ms"));
      tr.appendChild(
        el(
          "td",
          "",
          String(run.cache_hits_exact || 0) +
            "/" +
            String(run.cache_hits_ast || 0) +
            "/" +
            String(run.cache_misses || 0),
        ),
      );
      tr.appendChild(el("td", "", run.actor_id || run.actor_kind || "-"));
      tr.appendChild(el("td", "", formatTimestamp(run.created_at_ms)));
      rows.push(tr);
    }
    runsTbody.replaceChildren(...rows);
    runsEmpty.hidden = rows.length > 0;
  }

  async function loadRuns() {
    const params = new URLSearchParams();
    const repo = filterRepoInput.value.trim();
    const state = filterStateSelect.value.trim();
    if (repo) params.set("repo_id", repo);
    if (state) params.set("state", state);
    params.set("limit", "50");
    const qs = params.toString();
    const data = await apiGetJson("/runs" + (qs ? "?" + qs : ""));
    renderRuns(data);
  }

  function highlightStepFromHash() {
    const hash = window.location.hash || "";
    const rawStep = hash.startsWith("#step-") ? hash.slice("#step-".length) : "";
    let targetStep = "";
    if (rawStep) {
      try {
        targetStep = decodeURIComponent(rawStep);
      } catch {
        targetStep = rawStep;
      }
    }
    const prefersReduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    for (const tr of stepsTbody.querySelectorAll("tr")) {
      const sid = tr.getAttribute("data-step-id") || "";
      const matched = Boolean(targetStep) && sid === targetStep;
      tr.classList.toggle("step-highlighted", matched);
      if (matched && typeof tr.scrollIntoView === "function") {
        tr.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block: "center" });
      }
    }
  }

  function renderDiagnostics(diags, advisorySteps) {
    const advSet = advisorySteps instanceof Set ? advisorySteps : new Set();
    const cards = [];
    for (const bundle of Array.isArray(diags) ? diags : []) {
      const stepId = String(bundle.step_id || "step");
      const isAdvisory = advSet.has(stepId);
      const items = Array.isArray(bundle.diagnostics) ? bundle.diagnostics : [];
      for (const item of items) {
        const card = el(
          "article",
          isAdvisory ? "diag-card diag-card-advisory" : "diag-card",
        );
        const locParts = [];
        if (item.file) {
          let loc = String(item.file);
          if (item.line) loc += ":" + String(item.line);
          if (item.column) loc += ":" + String(item.column);
          locParts.push(loc);
        }
        if (item.code) locParts.push("[" + String(item.code) + "]");
        locParts.push(stepId);
        if (isAdvisory) locParts.push("[advisory]");
        card.appendChild(el("p", "diag-header", locParts.join(" ")));
        card.appendChild(el("p", "diag-message", item.message || ""));
        if (item.ast_context && item.ast_context.enclosing_symbol) {
          card.appendChild(el("p", "meta-line", "in " + String(item.ast_context.enclosing_symbol)));
        }
        if (item.ast_context && item.ast_context.snippet) {
          card.appendChild(el("pre", "diag-snippet", item.ast_context.snippet));
        }
        if (item.hint) {
          card.appendChild(el("p", "meta-line", "hint: " + String(item.hint)));
        }
        cards.push(card);
      }
      if (bundle.truncated_count > 0) {
        cards.push(
          el(
            "p",
            "meta-line",
            "Step " + String(bundle.step_id || "") + ": " + String(bundle.truncated_count) + " additional diagnostic(s) truncated.",
          ),
        );
      }
    }
    if (cards.length === 0) {
      diagnosticsList.replaceChildren(el("p", "empty-state", "No diagnostics reported."));
    } else {
      diagnosticsList.replaceChildren(...cards);
    }
  }

  async function loadStepLogs(runId, stepId) {
    if (logAbort) logAbort.abort();
    logAbort = new AbortController();
    const seq = (logRequestSeq += 1);
    const url =
      "/runs/" +
      encodeURIComponent(runId) +
      "/logs?step=" +
      encodeURIComponent(stepId) +
      "&tail_bytes=65536";
    logViewer.setAttribute("aria-busy", "true");
    try {
      const data = await apiGetJson(url, logAbort.signal);
      if (seq !== logRequestSeq) return;
      logMeta.textContent =
        "Step " +
        String(data.step_id || stepId) +
        " · exit=" +
        String(data.exit_code) +
        " · " +
        String(data.returned_bytes || 0) +
        "/" +
        String(data.total_bytes || 0) +
        " bytes" +
        (data.truncated ? " (tail truncated)" : "");
      logViewer.textContent = String(data.log || "");
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (seq !== logRequestSeq) return;
      logViewer.textContent = "";
      logMeta.textContent = "Failed to load logs for step " + stepId + ".";
      throw err;
    } finally {
      if (seq === logRequestSeq) {
        logViewer.removeAttribute("aria-busy");
      }
    }
  }

  function renderRunDetail(run) {
    activeRunId = String(run.run_id || "");
    const terminal = isTerminalRunState(run.state);
    if (terminal) {
      stopStream();
    }
    document.title = activeRunId ? activeRunId + " | Sumex Run Inspector" : "Sumex Run Inspector";
    streamToggleBtn.hidden = !activeRunId || terminal;

    runSummary.replaceChildren();
    appendStat(runSummary, "Run ID", run.run_id || "-");
    appendStat(runSummary, "Repository", run.repo_id || "-");
    appendStat(runSummary, "State", run.state || "-");
    appendStat(runSummary, "Patch-to-Feedback", String(run.patch_to_feedback_ms || 0) + " ms");
    appendStat(runSummary, "Base Commit", run.base_commit || "-");

    const policy = run.policy || {};
    const violations = Array.isArray(policy.violations) ? policy.violations : [];
    const contributors = Array.isArray(policy.blast_radius_contributors)
      ? policy.blast_radius_contributors
      : [];
    const policyNodes = [
      el(
        "p",
        "",
        "Decision: " +
          String(policy.decision || "-") +
          " · Risk: " +
          String(policy.risk_level || "-") +
          " · Blast Radius: " +
          String(policy.blast_radius_score ?? 0),
      ),
    ];
    if (violations.length > 0) {
      const ul = el("ul");
      for (const v of violations) {
        ul.appendChild(el("li", "", v));
      }
      policyNodes.push(ul);
    }
    if (contributors.length > 0) {
      policyNodes.push(el("p", "meta-line", "Blast Radius Contributors:"));
      const cul = el("ul");
      for (const c of contributors) {
        cul.appendChild(el("li", "", c));
      }
      policyNodes.push(cul);
    }
    runPolicy.replaceChildren(...policyNodes);

    const provHash = String(run.provenance_cas_hash || "").trim();
    const bundleHash = String(run.provenance_bundle_cas_hash || "").trim();
    if (!provHash && !bundleHash) {
      runProvenance.replaceChildren(el("p", "empty-state", "No provenance recorded."));
    } else {
      const provNodes = [];
      provNodes.push(
        el("p", "meta-line", "SLSA Provenance CAS Hash: " + (provHash || "None")),
      );
      provNodes.push(
        el("p", "meta-line", "Cosign Bundle CAS Hash: " + (bundleHash || "None")),
      );
      runProvenance.replaceChildren(...provNodes);
    }

    const evals = Array.isArray(run.eval_verdicts) ? run.eval_verdicts : [];
    if (evals.length === 0) {
      runEvals.replaceChildren(el("p", "empty-state", "No eval verdicts recorded."));
    } else {
      const evalNodes = [];
      for (const ev of evals) {
        const card = el("article", "diag-card");
        const header = el("p", "diag-header");
        header.appendChild(el("span", "", String(ev.eval_id || "eval") + " "));
        header.appendChild(
          el(
            "span",
            ev.passed ? "badge badge-ok" : "badge badge-err",
            ev.passed ? "PASS" : "FAIL",
          ),
        );
        card.appendChild(header);
        card.appendChild(
          el(
            "p",
            "meta-line",
            "Model: " +
              String(ev.model || "-") +
              " · Score: " +
              String(ev.score ?? "-"),
          ),
        );
        if (ev.reasoning) {
          card.appendChild(el("p", "diag-message", String(ev.reasoning)));
        }
        evalNodes.push(card);
      }
      runEvals.replaceChildren(...evalNodes);
    }

    const stepRows = [];
    const advisorySteps = new Set();
    const steps = Array.isArray(run.steps) ? run.steps : [];
    for (const s of steps) {
      const tr = el("tr");
      const sid = String(s.step_id || "");
      const isAdvisory = Boolean(s.advisory);
      if (isAdvisory) {
        advisorySteps.add(sid);
      }
      tr.setAttribute("id", "step-" + sid);
      tr.setAttribute("data-step-id", sid);
      const th = el("th", "", sid);
      th.setAttribute("scope", "row");
      if (isAdvisory) {
        th.appendChild(el("span", "advisory-tag", "[advisory]"));
      }
      tr.appendChild(th);

      const stTd = el("td");
      stTd.appendChild(el("span", badgeClass(s.state), s.state || "-"));
      tr.appendChild(stTd);

      tr.appendChild(el("td", "", s.cache_hit || "-"));
      tr.appendChild(el("td", "", String(s.exit_code ?? "-")));
      tr.appendChild(el("td", "", String(s.duration_ms || 0) + " ms"));
      tr.appendChild(el("td", "", s.runner_backend || "-"));

      const logTd = el("td");
      const btn = el("button", "", "View Logs");
      btn.type = "button";
      btn.setAttribute("aria-label", "View logs for step " + sid);
      btn.addEventListener("click", async () => {
        clearBanner(errorBanner);
        try {
          await loadStepLogs(activeRunId, sid);
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        }
      });
      logTd.appendChild(btn);
      tr.appendChild(logTd);
      stepRows.push(tr);
    }
    stepsTbody.replaceChildren(...stepRows);
    stepsEmpty.hidden = stepRows.length > 0;
    highlightStepFromHash();
    renderDiagnostics(run.diagnostics, advisorySteps);
  }

  async function openRunDetail(runId, pushHistory) {
    if (!runId) return;
    stopStream();
    lookupRunInput.value = runId;
    selectTab(document.getElementById("tab-run-detail"), false);
    if (pushHistory && window.history && typeof window.history.pushState === "function") {
      const targetPath = "/ui/runs/" + encodeURIComponent(runId);
      if (window.location.pathname !== targetPath) {
        window.history.pushState({ runId }, "", targetPath);
      }
    }
    await loadRunDetail(runId, true);
  }

  async function loadRunDetail(runId, clearLog) {
    if (!runId) return;
    if (clearLog) {
      logMeta.textContent = "Select a step log button above to view redacted output.";
      logViewer.textContent = "";
    }
    const run = await apiGetJson("/runs/" + encodeURIComponent(runId));
    renderRunDetail(run);
  }

  async function loadFinOps() {
    const data = await apiGetJson("/finops");
    finopsMetrics.replaceChildren();
    appendStat(finopsMetrics, "Total Runs", data.total_runs ?? 0);
    appendStat(finopsMetrics, "Passed / Failed / Blocked", (data.passed_runs ?? 0) + " / " + (data.failed_runs ?? 0) + " / " + (data.blocked_runs ?? 0));
    appendStat(finopsMetrics, "Tokens Saved", data.total_tokens_saved ?? 0);
    appendStat(finopsMetrics, "Compute vCPU ms", data.total_compute_vcpu_ms ?? 0);
    appendStat(finopsMetrics, "Avg Feedback", Math.round(Number(data.avg_patch_to_feedback_ms || 0)) + " ms");
    appendStat(finopsMetrics, "Cache (E/A/M)", (data.cache_hits_exact ?? 0) + " / " + (data.cache_hits_ast ?? 0) + " / " + (data.cache_misses ?? 0));

    const rows = [];
    for (const repo of Array.isArray(data.by_repo) ? data.by_repo : []) {
      const tr = el("tr");
      const th = el("th", "", repo.repo_id || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "", repo.runs ?? 0));
      tr.appendChild(el("td", "", (repo.passed_runs ?? 0) + " / " + (repo.failed_runs ?? 0) + " / " + (repo.blocked_runs ?? 0)));
      tr.appendChild(el("td", "", repo.tokens_saved ?? 0));
      tr.appendChild(el("td", "", repo.compute_vcpu_ms ?? 0));
      tr.appendChild(el("td", "", (repo.cache_hits_exact ?? 0) + "/" + (repo.cache_hits_ast ?? 0) + "/" + (repo.cache_misses ?? 0)));
      rows.push(tr);
    }
    finopsRepoTbody.replaceChildren(...rows);
    finopsEmpty.hidden = rows.length > 0;
  }

  async function loadCluster() {
    const data = await apiGetJson("/cluster/status");
    clusterSummary.replaceChildren();
    if (!data || !data.enabled) {
      appendStat(clusterSummary, "Cluster Mode", "Disabled");
      clusterTbody.replaceChildren();
      clusterEmpty.hidden = false;
      return;
    }
    const c = data.cluster || {};
    appendStat(clusterSummary, "Cluster Mode", "Enabled");
    appendStat(clusterSummary, "Queued Steps", c.queued_steps ?? 0);
    appendStat(clusterSummary, "Workers", Array.isArray(c.workers) ? c.workers.length : 0);
    appendStat(clusterSummary, "Slots (used/eff/max)", (c.in_flight_slots ?? 0) + " / " + (c.effective_slots ?? 0) + " / " + (c.total_slots ?? 0));
    appendStat(clusterSummary, "vCPUs (used/total)", (c.used_vcpus ?? 0) + " / " + (c.total_vcpus ?? 0));
    appendStat(clusterSummary, "Memory MB (used/total)", (c.used_memory_mb ?? 0) + " / " + (c.total_memory_mb ?? 0));

    const rows = [];
    for (const w of Array.isArray(c.workers) ? c.workers : []) {
      const tr = el("tr");
      const th = el("th", "", w.worker_id || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      const stTd = el("td");
      const stateLabel = deriveWorkerState(w);
      stTd.appendChild(el("span", badgeClass(stateLabel), stateLabel));
      tr.appendChild(stTd);
      tr.appendChild(el("td", "", w.pool || "-"));
      tr.appendChild(el("td", "", w.backend || "-"));
      tr.appendChild(el("td", "", (w.in_flight ?? 0) + "/" + (w.effective_slots ?? 0) + "/" + (w.max_slots ?? 0)));
      tr.appendChild(el("td", "", (w.used_vcpus ?? 0) + "/" + (w.capacity_vcpus ?? 0)));
      tr.appendChild(el("td", "", (w.used_memory_mb ?? 0) + "/" + (w.capacity_memory_mb ?? 0)));
      tr.appendChild(el("td", "", w.l1_cached_blobs ?? 0));
      rows.push(tr);
    }
    clusterTbody.replaceChildren(...rows);
    clusterEmpty.hidden = rows.length > 0;
  }

  async function loadQueue() {
    const data = await apiGetJson("/queue");
    const active = Array.isArray(data && data.active) ? data.active : [];
    const merged = Array.isArray(data && data.merged) ? data.merged : [];
    const rejected = Array.isArray(data && data.rejected) ? data.rejected : [];
    queueSummary.replaceChildren();
    appendStat(queueSummary, "Active", active.length);
    appendStat(queueSummary, "Merged", merged.length);
    appendStat(queueSummary, "Rejected", rejected.length);

    const rows = [];
    for (const item of active) {
      const tr = el("tr");
      const th = el("th", "", item.patch_id || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "", item.repo_id || "-"));
      const qStatusTd = el("td");
      qStatusTd.appendChild(el("span", badgeClass(item.status), item.status || "-"));
      tr.appendChild(qStatusTd);
      tr.appendChild(el("td", "", item.base_commit || "-"));
      const paths = Array.isArray(item.touched_paths) ? item.touched_paths.join(", ") : "-";
      tr.appendChild(el("td", "", paths || "-"));
      rows.push(tr);
    }
    queueTbody.replaceChildren(...rows);
    queueEmpty.hidden = rows.length > 0;
  }

  async function refreshAll() {
    clearBanner(errorBanner);
    mainContent.setAttribute("aria-busy", "true");
    try {
      const tasks = [loadRuns(), loadFinOps(), loadCluster(), loadQueue()];
      if (activeRunId) {
        tasks.push(loadRunDetail(activeRunId, false));
      }
      const results = await Promise.allSettled(tasks);
      const failures = [];
      let sawUnauthorized = false;
      for (const r of results) {
        if (r.status === "rejected") {
          if (r.reason && r.reason.status === 401) {
            sawUnauthorized = true;
          }
          failures.push(r.reason instanceof Error ? r.reason.message : String(r.reason));
        }
      }
      if (failures.length > 0) {
        setError(sawUnauthorized ? "Unauthorized (401). Enter a valid Bearer token above and click Apply." : failures[0]);
      } else {
        setStatus("Telemetry refreshed at " + new Date().toISOString().slice(11, 19) + "Z.");
      }
    } finally {
      mainContent.removeAttribute("aria-busy");
    }
  }

  authForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const candidate = tokenInput.value.trim();
    if (!candidate) return;
    bearerToken = candidate;
    tokenInput.value = "";
    updateAuthStatus();
    refreshAll();
  });

  clearTokenBtn.addEventListener("click", () => {
    bearerToken = "";
    tokenInput.value = "";
    updateAuthStatus();
    refreshAll();
  });

  refreshAllBtn.addEventListener("click", () => refreshAll());

  runsFilterForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearBanner(errorBanner);
    try {
      await loadRuns();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  });

  runLookupForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const id = lookupRunInput.value.trim().replace(/\/+$/, "");
    if (!id) return;
    clearBanner(errorBanner);
    try {
      await openRunDetail(id, true);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  });

  function resetRunDetailState() {
    activeRunId = "";
    document.title = "Sumex Run Inspector";
    lookupRunInput.value = "";
    streamToggleBtn.hidden = true;
    runSummary.replaceChildren();
    runPolicy.replaceChildren();
    runProvenance.replaceChildren();
    runEvals.replaceChildren();
    stepsTbody.replaceChildren();
    stepsEmpty.hidden = true;
    diagnosticsList.replaceChildren();
    logMeta.textContent = "Select a step log button above to view redacted output.";
    logViewer.textContent = "";
  }

  window.addEventListener("popstate", async () => {
    stopStream();
    clearBanner(errorBanner);
    const id = detectInitialRunId();
    if (id) {
      try {
        await openRunDetail(id, false);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } else {
      resetRunDetailState();
      selectTab(document.getElementById("tab-runs"), false);
    }
  });

  streamToggleBtn.addEventListener("click", () => {
    if (streamAbort) {
      stopStream();
      setStatus("Live event stream stopped.");
    } else if (activeRunId) {
      startEventStream(activeRunId, false);
    }
  });

  window.addEventListener("hashchange", highlightStepFromHash);

  // Route deep links (/runs/<id> or /ui/runs/<id>) straight to Run Detail.
  function detectInitialRunId() {
    const path = window.location.pathname || "";
    const uiPrefix = "/ui/runs/";
    const runsPrefix = "/runs/";
    const raw = (
      path.startsWith(uiPrefix)
        ? path.slice(uiPrefix.length)
        : path.startsWith(runsPrefix)
          ? path.slice(runsPrefix.length)
          : ""
    ).replace(/\/+$/, "");
    if (!raw) return "";
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }

  updateAuthStatus();
  const initialRunId = detectInitialRunId();
  if (initialRunId) {
    activeRunId = initialRunId;
    lookupRunInput.value = initialRunId;
    selectTab(document.getElementById("tab-run-detail"), false);
  }
  refreshAll();
})();
