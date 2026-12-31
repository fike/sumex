"use strict";

(() => {
  // Stored strictly in page memory; never persisted to browser storage, cookies, or URLs.
  let bearerToken = "";
  let authState = "none";
  let authEpoch = 0;
  let activeRunId = "";
  let runDetailAbort = null;
  let runDetailRequestSeq = 0;
  let refreshAbort = null;
  let refreshSeq = 0;
  let refreshInFlight = false;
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
  let activeLogStepId = "";
  let activeLogRawText = "";
  let activeLogMetaBase = "";
  let logLineNumbers = false;
  let logWrap = true;
  let allFetchedRuns = [];
  let runsPage = 1;
  let autoRefreshTimer = null;
  let lastCopyAnnouncement = "";
  const copyTimers = new WeakMap();
  const copyOriginalLabels = new WeakMap();

  const RUNS_PAGE_SIZE = 25;
  const AUTO_REFRESH_MS = 15000;
  const SSE_RETRY_DELAYS_MS = [1000, 2000, 4000, 8000];

  const mainContent = document.getElementById("main-content");
  const colorSchemeMeta = document.querySelector('meta[name="color-scheme"]');
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));

  const authForm = document.getElementById("auth-form");
  const tokenInput = document.getElementById("bearer-token");
  const clearTokenBtn = document.getElementById("clear-token");
  const authStatus = document.getElementById("auth-status");
  const refreshAllBtn = document.getElementById("refresh-all");
  const autoRefreshBtn = document.getElementById("auto-refresh-toggle");
  const themeToggleBtn = document.getElementById("theme-toggle");
  const statusBanner = document.getElementById("status-banner");
  const errorBanner = document.getElementById("error-banner");
  const errorBannerText = document.getElementById("error-banner-text");
  const dismissErrorBtn = document.getElementById("dismiss-error");
  const copyStatus = document.getElementById("copy-status");

  const runsFilterForm = document.getElementById("runs-filter-form");
  const filterRunIdInput = document.getElementById("filter-run-id");
  const filterRepoInput = document.getElementById("filter-repo");
  const filterStateSelect = document.getElementById("filter-state");
  const runsLimitSelect = document.getElementById("runs-limit");
  const runsTbody = document.getElementById("runs-tbody");
  const runsPagination = document.getElementById("runs-pagination");
  const runsPagePrev = document.getElementById("runs-page-prev");
  const runsPageInfo = document.getElementById("runs-page-info");
  const runsPageNext = document.getElementById("runs-page-next");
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

  const logTailSelect = document.getElementById("log-tail-bytes");
  const logSearchInput = document.getElementById("log-search");
  const logLineNumbersBtn = document.getElementById("log-line-numbers");
  const logWrapToggleBtn = document.getElementById("log-wrap-toggle");
  const logCopyBtn = document.getElementById("log-copy-btn");
  const logDownloadBtn = document.getElementById("log-download-btn");
  const logMeta = document.getElementById("log-meta");
  const logViewer = document.getElementById("log-viewer");

  const finopsMetrics = document.getElementById("finops-metrics");
  const finopsCompilerCache = document.getElementById("finops-compiler-cache");
  const finopsRepoTbody = document.getElementById("finops-repo-tbody");
  const finopsEmpty = document.getElementById("finops-empty");
  const finopsAgentTbody = document.getElementById("finops-agent-tbody");
  const finopsAgentEmpty = document.getElementById("finops-agent-empty");

  const clusterSummary = document.getElementById("cluster-summary");
  const clusterTbody = document.getElementById("cluster-tbody");
  const clusterEmpty = document.getElementById("cluster-empty");

  const queueSummary = document.getElementById("queue-summary");
  const queueTbody = document.getElementById("queue-tbody");
  const queueEmpty = document.getElementById("queue-empty");
  const queueMergedList = document.getElementById("queue-merged-list");
  const queueMergedEmpty = document.getElementById("queue-merged-empty");
  const queueRejectedList = document.getElementById("queue-rejected-list");
  const queueRejectedEmpty = document.getElementById("queue-rejected-empty");

  const pollerSummary = document.getElementById("poller-summary");
  const pollerPrsTbody = document.getElementById("poller-prs-tbody");
  const pollerPrsEmpty = document.getElementById("poller-prs-empty");
  const pollerEventsTbody = document.getElementById("poller-events-tbody");
  const pollerEventsEmpty = document.getElementById("poller-events-empty");

  const schedulerSummary = document.getElementById("scheduler-summary");
  const schedulerRunsTbody = document.getElementById("scheduler-runs-tbody");
  const schedulerEmpty = document.getElementById("scheduler-empty");

  const verifyAuditBtn = document.getElementById("verify-audit-btn");
  const auditResult = document.getElementById("audit-result");

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearBanner(node) {
    if (node === errorBanner) {
      errorBannerText.textContent = "";
    } else {
      node.textContent = "";
    }
    node.hidden = true;
  }

  function setStatus(message) {
    clearBanner(errorBanner);
    statusBanner.textContent = message;
    statusBanner.hidden = !message;
  }

  function setError(message) {
    clearBanner(statusBanner);
    errorBannerText.textContent = message;
    errorBanner.hidden = !message;
  }

  function announceCopy(message) {
    let text = message;
    if (text === lastCopyAnnouncement) text += "\u00A0";
    lastCopyAnnouncement = text;
    copyStatus.textContent = "";
    window.requestAnimationFrame(() => {
      copyStatus.textContent = text;
    });
  }

  function legacyCopy(text) {
    const prev = document.activeElement;
    const field = document.createElement("textarea");
    field.value = text;
    field.setAttribute("readonly", "");
    field.style.position = "fixed";
    field.style.insetBlockStart = "0";
    field.style.opacity = "0";
    document.body.appendChild(field);
    field.select();
    try {
      return document.execCommand("copy");
    } catch {
      return false;
    } finally {
      field.remove();
      if (prev && typeof prev.focus === "function") {
        prev.focus({ preventScroll: true });
      }
    }
  }

  function reportCopyButton(button, ok, label) {
    if (button) {
      const prevTimer = copyTimers.get(button);
      if (prevTimer !== undefined) window.clearTimeout(prevTimer);
      if (!copyOriginalLabels.has(button)) {
        copyOriginalLabels.set(button, button.textContent || "Copy");
      }
      button.removeAttribute("data-copied");
      button.removeAttribute("data-failed");
      button.setAttribute(ok ? "data-copied" : "data-failed", "");
      button.textContent = ok ? "Copied" : "Failed";
      const timer = window.setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        const originalLabel = copyOriginalLabels.get(button);
        if (originalLabel !== undefined) {
          button.textContent = originalLabel;
          copyOriginalLabels.delete(button);
        }
        copyTimers.delete(button);
      }, 2000);
      copyTimers.set(button, timer);
    }
    announceCopy(ok ? "Copied " + label : "Copy failed for " + label);
  }

  async function copyText(text, label, button) {
    const value = String(text || "");
    if (!value) {
      reportCopyButton(button, false, label);
      return;
    }
    let ok = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(value);
        ok = true;
      } else {
        ok = legacyCopy(value);
      }
    } catch {
      ok = legacyCopy(value);
    }
    reportCopyButton(button, ok, label);
  }

  function makeCopyButton(value, ariaLabel, visibleText) {
    const btn = el("button", "btn-compact", visibleText || "Copy");
    btn.type = "button";
    btn.setAttribute("aria-label", ariaLabel);
    btn.addEventListener("click", () => copyText(value, ariaLabel, btn));
    return btn;
  }

  function systemScheme() {
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }

  function renderedScheme() {
    const content = colorSchemeMeta ? colorSchemeMeta.getAttribute("content") : "light dark";
    if (content === "dark" || content === "light") return content;
    return systemScheme();
  }

  function initThemeToggle() {
    if (!themeToggleBtn || !colorSchemeMeta) return;
    themeToggleBtn.addEventListener("click", () => {
      const target = renderedScheme() === "dark" ? "light" : "dark";
      colorSchemeMeta.setAttribute("content", target === systemScheme() ? "light dark" : target);
    });
  }

  function stopAutoRefresh() {
    if (autoRefreshTimer !== null) {
      window.clearInterval(autoRefreshTimer);
      autoRefreshTimer = null;
    }
    autoRefreshBtn.setAttribute("aria-pressed", "false");
    autoRefreshBtn.textContent = "Auto-refresh: Off";
  }

  function toggleAutoRefresh() {
    if (autoRefreshTimer !== null) {
      stopAutoRefresh();
      setStatus("Auto-refresh disabled.");
      return;
    }
    autoRefreshBtn.setAttribute("aria-pressed", "true");
    autoRefreshBtn.textContent = "Auto-refresh: On";
    autoRefreshTimer = window.setInterval(() => {
      if (!document.hidden) refreshAll({ auto: true });
    }, AUTO_REFRESH_MS);
    setStatus("Auto-refresh enabled (15s interval; Audit remains on demand).");
  }

  function updateAuthStatus() {
    if (bearerToken && authState === "active") {
      authStatus.textContent = "Token active";
      clearTokenBtn.hidden = false;
    } else if (bearerToken && authState === "checking") {
      authStatus.textContent = "Checking token...";
      clearTokenBtn.hidden = false;
    } else if (!bearerToken && authState === "rejected") {
      authStatus.textContent = "Token rejected";
      clearTokenBtn.hidden = true;
    } else {
      authStatus.textContent = "No token";
      clearTokenBtn.hidden = true;
    }
  }

  function makeAbortError() {
    if (typeof DOMException === "function") {
      return new DOMException("Aborted", "AbortError");
    }
    const err = new Error("Aborted");
    err.name = "AbortError";
    return err;
  }

  function isAbortError(err) {
    return Boolean(err && err.name === "AbortError");
  }

  function abortRunDetailRequest() {
    runDetailRequestSeq += 1;
    if (runDetailAbort) {
      runDetailAbort.abort();
      runDetailAbort = null;
    }
  }

  function clearRenderedTelemetry() {
    stopStream();
    abortRunDetailRequest();
    resetRunDetailState();

    allFetchedRuns = [];
    runsPage = 1;
    runsTbody.replaceChildren();
    runsPagination.hidden = true;
    runsPageInfo.textContent = "Page 1 of 1";
    runsPagePrev.disabled = true;
    runsPageNext.disabled = true;
    runsEmpty.hidden = true;

    finopsMetrics.replaceChildren();
    finopsCompilerCache.replaceChildren();
    finopsRepoTbody.replaceChildren();
    finopsEmpty.hidden = true;
    finopsAgentTbody.replaceChildren();
    finopsAgentEmpty.hidden = true;

    clusterSummary.replaceChildren();
    clusterTbody.replaceChildren();
    clusterEmpty.hidden = true;

    queueSummary.replaceChildren();
    queueTbody.replaceChildren();
    queueEmpty.hidden = true;
    queueMergedList.replaceChildren();
    queueMergedEmpty.hidden = true;
    queueRejectedList.replaceChildren();
    queueRejectedEmpty.hidden = true;

    pollerSummary.replaceChildren();
    pollerPrsTbody.replaceChildren();
    pollerPrsEmpty.hidden = true;
    pollerEventsTbody.replaceChildren();
    pollerEventsEmpty.hidden = true;

    schedulerSummary.replaceChildren();
    schedulerRunsTbody.replaceChildren();
    schedulerEmpty.hidden = true;

    auditResult.replaceChildren(
      el("p", "empty-state", "Click Verify Audit Chain to validate the audit log."),
    );
  }

  function handleUnauthorized() {
    stopAutoRefresh();
    stopStream();
    if (bearerToken) {
      bearerToken = "";
      authState = "rejected";
      authEpoch += 1;
      clearRenderedTelemetry();
    }
    updateAuthStatus();
    tokenInput.focus();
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
    const reqEpoch = authEpoch;
    const resp = await fetch(url, {
      method: "GET",
      headers: authHeaders("application/json"),
      cache: "no-store",
      credentials: "same-origin",
      signal,
    });
    if (reqEpoch !== authEpoch) throw makeAbortError();
    if (resp.status === 401) {
      handleUnauthorized();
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
    const data = await resp.json();
    if (reqEpoch !== authEpoch) throw makeAbortError();
    if (bearerToken && authState !== "active") {
      authState = "active";
      updateAuthStatus();
    }
    return data;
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
      up === "VALID" ||
      up === "PASSED_WAITING_HEAD" ||
      up === "PASSEDWAITINGHEAD"
    ) {
      return "badge badge-ok";
    }
    if (
      up === "FAILED" ||
      up === "ERROR" ||
      up === "BLOCKED_BY_POLICY" ||
      up === "CRITICAL" ||
      up === "SHEDDING" ||
      up === "UNHEALTHY" ||
      up === "REJECTED" ||
      up === "INVALID"
    ) {
      return "badge badge-err";
    }
    if (
      up === "RUNNING" ||
      up === "QUEUED" ||
      up === "PENDING" ||
      up === "SPECULATING" ||
      up === "BUSY" ||
      up === "INFO"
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

  function appendStat(container, label, value, copyValue, copyAriaLabel) {
    const card = el("div", "stat-card");
    card.appendChild(el("p", "stat-label", label));
    if (copyValue) {
      const row = el("div", "stat-value-row");
      row.appendChild(el("p", "stat-value", value));
      row.appendChild(makeCopyButton(copyValue, copyAriaLabel || "Copy " + label, "Copy"));
      card.appendChild(row);
    } else {
      card.appendChild(el("p", "stat-value", value));
    }
    container.appendChild(card);
  }

  function formatTimestamp(ms) {
    const n = Number(ms);
    if (!Number.isFinite(n) || n <= 0) return "-";
    return new Date(n).toISOString().replace("T", " ").slice(0, 19) + "Z";
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (!Number.isFinite(n) || n <= 0) return "0 B";
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GiB";
    if (n >= 1048576) return (n / 1048576).toFixed(2) + " MiB";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KiB";
    return String(n) + " B";
  }

  function formatPercent(ratio) {
    const n = Number(ratio || 0);
    if (!Number.isFinite(n)) return "0.0%";
    return (n * 100).toFixed(1) + "%";
  }

  function makeOpenRunButton(runId) {
    const id = String(runId || "");
    const btn = el("button", "", id || "-");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      if (!id) return;
      clearBanner(errorBanner);
      try {
        await openRunDetail(id, true);
      } catch (err) {
        if (isAbortError(err)) return;
        setError(err instanceof Error ? err.message : String(err));
      }
    });
    return btn;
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
    streamRunId = "";
    streamAttempt = 0;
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
      const reqEpoch = authEpoch;
      const resp = await fetch("/runs/" + encodeURIComponent(runId) + "/events", {
        method: "GET",
        headers: authHeaders("text/event-stream"),
        cache: "no-store",
        credentials: "same-origin",
        signal: myAbort.signal,
      });
      if (reqEpoch !== authEpoch || streamAbort !== myAbort || streamUserStopped) {
        return;
      }
      if (resp.status === 401) {
        handleUnauthorized();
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
      if (bearerToken && authState !== "active") {
        authState = "active";
        updateAuthStatus();
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (true) {
        const chunk = await reader.read();
        if (reqEpoch !== authEpoch || streamAbort !== myAbort || streamUserStopped) {
          return;
        }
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
      if (isAbortError(err)) return;
      if (streamRunId === runId && !streamUserStopped) {
        setError(err instanceof Error ? err.message : String(err));
        stopStream();
      }
    }
  }

  function renderFilteredRuns() {
    const idNeedle = filterRunIdInput.value.trim().toLowerCase();
    const filtered = idNeedle
      ? allFetchedRuns.filter((run) => String(run.run_id || "").toLowerCase().includes(idNeedle))
      : allFetchedRuns;
    const totalPages = Math.max(1, Math.ceil(filtered.length / RUNS_PAGE_SIZE));
    if (runsPage > totalPages) runsPage = totalPages;
    if (runsPage < 1) runsPage = 1;
    const start = (runsPage - 1) * RUNS_PAGE_SIZE;
    const slice = filtered.slice(start, start + RUNS_PAGE_SIZE);

    const rows = [];
    for (const run of slice) {
      const tr = el("tr");
      const th = el("th");
      th.setAttribute("scope", "row");
      th.appendChild(makeOpenRunButton(run.run_id));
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
    runsPagination.hidden = filtered.length <= RUNS_PAGE_SIZE;
    runsPageInfo.textContent =
      "Page " +
      String(runsPage) +
      " of " +
      String(totalPages) +
      " (" +
      String(filtered.length) +
      " runs)";
    runsPagePrev.disabled = runsPage <= 1;
    runsPageNext.disabled = runsPage >= totalPages;
  }

  function renderRuns(data) {
    allFetchedRuns = Array.isArray(data && data.runs) ? data.runs : [];
    renderFilteredRuns();
  }

  async function loadRuns(signal) {
    const params = new URLSearchParams();
    const repo = filterRepoInput.value.trim();
    const state = filterStateSelect.value.trim();
    const limitVal = Number(runsLimitSelect.value || 50);
    const clampedLimit = Number.isFinite(limitVal)
      ? Math.max(1, Math.min(200, Math.round(limitVal)))
      : 50;
    if (repo) params.set("repo_id", repo);
    if (state) params.set("state", state);
    params.set("limit", String(clampedLimit));
    const qs = params.toString();
    const data = await apiGetJson("/runs" + (qs ? "?" + qs : ""), signal);
    renderRuns(data);
  }

  function highlightStepFromHash(shouldScroll) {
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
      if (Boolean(shouldScroll) && matched && typeof tr.scrollIntoView === "function") {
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
        const header = el("p", "diag-header");
        if (item.severity) {
          header.appendChild(
            el("span", badgeClass(item.severity), String(item.severity).toUpperCase()),
          );
        }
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
        header.appendChild(el("span", "", locParts.join(" ")));
        card.appendChild(header);
        card.appendChild(el("p", "diag-message", item.message || ""));
        if (item.ast_context && item.ast_context.enclosing_symbol) {
          card.appendChild(el("p", "meta-line", "in " + String(item.ast_context.enclosing_symbol)));
        }
        if (item.ast_context && item.ast_context.snippet) {
          card.appendChild(el("pre", "diag-snippet", item.ast_context.snippet));
        }
        const stack = Array.isArray(item.clean_stack_trace) ? item.clean_stack_trace : [];
        if (stack.length > 0) {
          card.appendChild(el("p", "meta-line", "Stack trace:"));
          const ol = el("ol", "diag-stack");
          for (const frame of stack) {
            ol.appendChild(el("li", "", frame));
          }
          card.appendChild(ol);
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
            "Step " +
              String(bundle.step_id || "") +
              ": " +
              String(bundle.truncated_count) +
              " additional diagnostic(s) truncated.",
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

  function renderLogViewer() {
    logViewer.classList.toggle("log-viewer-nowrap", !logWrap);
    if (!activeLogStepId) {
      logViewer.textContent = "";
      return;
    }
    const allLines = activeLogRawText ? activeLogRawText.split("\n") : [];
    const query = logSearchInput.value.trim().toLowerCase();
    const matched = [];
    for (let i = 0; i < allLines.length; i += 1) {
      const line = allLines[i];
      if (!query || line.toLowerCase().includes(query)) {
        matched.push(logLineNumbers ? String(i + 1) + ": " + line : line);
      }
    }
    logViewer.textContent = matched.join("\n");
    if (query) {
      logMeta.textContent =
        activeLogMetaBase +
        " · showing " +
        String(matched.length) +
        "/" +
        String(allLines.length) +
        " matching line(s)";
    } else {
      logMeta.textContent = activeLogMetaBase;
    }
  }

  function clearActiveLog() {
    logRequestSeq += 1;
    if (logAbort) {
      logAbort.abort();
      logAbort = null;
    }
    activeLogStepId = "";
    activeLogRawText = "";
    activeLogMetaBase = "";
    logViewer.removeAttribute("aria-busy");
    logMeta.textContent = "Select a step log button above to view redacted output.";
    logViewer.textContent = "";
  }

  async function loadStepLogs(runId, stepId) {
    if (logAbort) logAbort.abort();
    const myAbort = new AbortController();
    logAbort = myAbort;
    const seq = (logRequestSeq += 1);
    const tailBytes = Number(logTailSelect.value || 65536);
    const clampedTail = Number.isFinite(tailBytes)
      ? Math.max(1024, Math.min(1048576, Math.round(tailBytes)))
      : 65536;
    const url =
      "/runs/" +
      encodeURIComponent(runId) +
      "/logs?step=" +
      encodeURIComponent(stepId) +
      "&tail_bytes=" +
      String(clampedTail);
    logViewer.setAttribute("aria-busy", "true");
    try {
      const data = await apiGetJson(url, myAbort.signal);
      if (seq !== logRequestSeq || runId !== activeRunId) return;
      activeLogStepId = String(data.step_id || stepId);
      activeLogRawText = String(data.log || "");
      activeLogMetaBase =
        "Step " +
        activeLogStepId +
        " · exit=" +
        String(data.exit_code) +
        " · " +
        String(data.returned_bytes || 0) +
        "/" +
        String(data.total_bytes || 0) +
        " bytes" +
        (data.truncated ? " (tail truncated)" : "");
      renderLogViewer();
    } catch (err) {
      if (isAbortError(err)) return;
      if (seq !== logRequestSeq || runId !== activeRunId) return;
      activeLogStepId = "";
      activeLogRawText = "";
      activeLogMetaBase = "";
      logViewer.textContent = "";
      logMeta.textContent = "Failed to load logs for step " + stepId + ".";
      throw err;
    } finally {
      if (logAbort === myAbort) {
        logAbort = null;
      }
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
    appendStat(runSummary, "Run ID", run.run_id || "-", run.run_id || "", "Copy Run ID");
    appendStat(runSummary, "Repository", run.repo_id || "-");
    appendStat(runSummary, "State", run.state || "-");
    appendStat(runSummary, "Patch-to-Feedback", String(run.patch_to_feedback_ms || 0) + " ms");
    appendStat(
      runSummary,
      "Base Commit",
      run.base_commit || "-",
      run.base_commit || "",
      "Copy base commit",
    );
    appendStat(
      runSummary,
      "Virtual Tree Hash",
      run.virtual_tree_hash || "-",
      run.virtual_tree_hash || "",
      "Copy virtual tree hash",
    );
    const actorText = [run.actor_id || "-", run.actor_kind || ""].filter(Boolean).join(" / ");
    appendStat(runSummary, "Actor", actorText);
    appendStat(runSummary, "Model", run.model_name || "-");
    const sessText = run.session_id
      ? String(run.session_id) + " (#" + String(run.attempt_number || 1) + ")"
      : run.attempt_number
        ? "attempt #" + String(run.attempt_number)
        : "-";
    appendStat(runSummary, "Session / Attempt", sessText);
    appendStat(runSummary, "Tokens Saved", run.tokens_saved ?? 0);
    appendStat(runSummary, "Compute vCPU ms", run.compute_vcpu_ms ?? 0);
    appendStat(
      runSummary,
      "Cache (E/A/M)",
      String(run.cache_hits_exact ?? 0) +
        "/" +
        String(run.cache_hits_ast ?? 0) +
        "/" +
        String(run.cache_misses ?? 0),
    );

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
      const slsaRow = el("div", "inline-kv");
      slsaRow.appendChild(
        el("span", "meta-line", "SLSA Provenance CAS Hash: " + (provHash || "None")),
      );
      if (provHash) {
        slsaRow.appendChild(makeCopyButton(provHash, "Copy SLSA provenance CAS hash", "Copy"));
      }
      provNodes.push(slsaRow);

      const cosignRow = el("div", "inline-kv");
      cosignRow.appendChild(
        el("span", "meta-line", "Cosign Bundle CAS Hash: " + (bundleHash || "None")),
      );
      if (bundleHash) {
        cosignRow.appendChild(makeCopyButton(bundleHash, "Copy Cosign bundle CAS hash", "Copy"));
      }
      provNodes.push(cosignRow);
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
      const isFlaky = Boolean(s.flaky_detected);
      if (isAdvisory) {
        advisorySteps.add(sid);
      }
      tr.setAttribute("id", "step-" + sid);
      tr.setAttribute("data-step-id", sid);

      const th = el("th");
      th.setAttribute("scope", "row");
      const headWrap = el("div", "step-cell-head");
      const permalink = el("a", "step-permalink", sid);
      permalink.setAttribute("href", "#step-" + encodeURIComponent(sid));
      headWrap.appendChild(permalink);
      const fullStepUrl =
        window.location.origin +
        "/ui/runs/" +
        encodeURIComponent(activeRunId) +
        "#step-" +
        encodeURIComponent(sid);
      headWrap.appendChild(makeCopyButton(fullStepUrl, "Copy link for step " + sid, "Copy"));
      if (isAdvisory) {
        headWrap.appendChild(el("span", "advisory-tag", "[advisory]"));
      }
      if (isFlaky) {
        headWrap.appendChild(el("span", "flaky-tag", "[flaky]"));
      }
      th.appendChild(headWrap);
      tr.appendChild(th);

      const stTd = el("td");
      stTd.appendChild(el("span", badgeClass(s.state), s.state || "-"));
      tr.appendChild(stTd);

      tr.appendChild(el("td", "", s.cache_hit || "-"));
      tr.appendChild(el("td", "", String(s.exit_code ?? "-")));

      const durTd = el("td");
      durTd.appendChild(el("span", "", String(s.duration_ms || 0) + " ms"));
      const timingParts = [];
      if (Number(s.queue_wait_ms || 0) > 0) {
        timingParts.push("queue " + String(s.queue_wait_ms) + " ms");
      }
      if (Number(s.vm_boot_ms || 0) > 0) {
        timingParts.push("boot " + String(s.vm_boot_ms) + " ms");
      }
      if (timingParts.length > 0) {
        durTd.appendChild(el("span", "cell-sub", timingParts.join(" · ")));
      }
      tr.appendChild(durTd);

      const backendTd = el("td");
      backendTd.appendChild(el("span", "", s.runner_backend || "-"));
      if (s.worker_id) {
        backendTd.appendChild(el("span", "cell-sub", String(s.worker_id)));
      }
      tr.appendChild(backendTd);

      const logTd = el("td");
      const actions = el("div", "cell-actions");
      const btn = el("button", "btn-compact", "View Logs");
      btn.type = "button";
      btn.setAttribute("aria-label", "View logs for step " + sid);
      btn.addEventListener("click", async () => {
        clearBanner(errorBanner);
        try {
          await loadStepLogs(activeRunId, sid);
        } catch (err) {
          if (isAbortError(err)) return;
          setError(err instanceof Error ? err.message : String(err));
        }
      });
      actions.appendChild(btn);
      if (s.raw_log_cas_hash) {
        actions.appendChild(
          makeCopyButton(
            s.raw_log_cas_hash,
            "Copy log CAS hash for step " + sid,
            "Copy Hash",
          ),
        );
      }
      logTd.appendChild(actions);
      tr.appendChild(logTd);
      stepRows.push(tr);
    }
    stepsTbody.replaceChildren(...stepRows);
    stepsEmpty.hidden = stepRows.length > 0;
    highlightStepFromHash(false);
    renderDiagnostics(run.diagnostics, advisorySteps);
  }

  async function openRunDetail(runId, pushHistory) {
    if (!runId) return;
    const loaded = await loadRunDetail(runId, { clearLog: true });
    if (!loaded) return;
    lookupRunInput.value = runId;
    selectTab(document.getElementById("tab-run-detail"), false);
    if (pushHistory && window.history && typeof window.history.pushState === "function") {
      const targetPath = "/ui/runs/" + encodeURIComponent(runId);
      if (window.location.pathname !== targetPath) {
        window.history.pushState({ runId }, "", targetPath);
      }
    }
    highlightStepFromHash(true);
  }

  async function loadRunDetail(runId, options) {
    if (!runId) return false;
    const clearLog =
      typeof options === "boolean" ? options : Boolean(options && options.clearLog);
    const externalSignal =
      options && typeof options === "object" ? options.signal : undefined;
    if (runDetailAbort) runDetailAbort.abort();
    const myAbort = new AbortController();
    runDetailAbort = myAbort;
    const seq = (runDetailRequestSeq += 1);
    let onExternalAbort = null;
    if (externalSignal) {
      if (externalSignal.aborted) {
        myAbort.abort();
      } else {
        onExternalAbort = () => myAbort.abort();
        externalSignal.addEventListener("abort", onExternalAbort, { once: true });
      }
    }
    try {
      const run = await apiGetJson(
        "/runs/" + encodeURIComponent(runId),
        myAbort.signal,
      );
      if (seq !== runDetailRequestSeq || myAbort.signal.aborted) return false;
      if (clearLog) {
        stopStream();
        logSearchInput.value = "";
        clearActiveLog();
      }
      renderRunDetail(run);
      return true;
    } catch (err) {
      if (isAbortError(err) || seq !== runDetailRequestSeq) return false;
      throw err;
    } finally {
      if (externalSignal && onExternalAbort) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
      if (runDetailAbort === myAbort) {
        runDetailAbort = null;
      }
    }
  }

  async function loadFinOps(signal) {
    const data = await apiGetJson("/finops", signal);
    finopsMetrics.replaceChildren();
    appendStat(finopsMetrics, "Total Runs", data.total_runs ?? 0);
    appendStat(
      finopsMetrics,
      "Passed / Failed / Blocked",
      String(data.passed_runs ?? 0) +
        " / " +
        String(data.failed_runs ?? 0) +
        " / " +
        String(data.blocked_runs ?? 0),
    );
    appendStat(finopsMetrics, "Tokens Saved", data.total_tokens_saved ?? 0);
    appendStat(finopsMetrics, "Compute vCPU ms", data.total_compute_vcpu_ms ?? 0);
    appendStat(
      finopsMetrics,
      "Avg Feedback",
      String(Math.round(Number(data.avg_patch_to_feedback_ms || 0))) + " ms",
    );
    appendStat(
      finopsMetrics,
      "Cache (E/A/M)",
      String(data.cache_hits_exact ?? 0) +
        " / " +
        String(data.cache_hits_ast ?? 0) +
        " / " +
        String(data.cache_misses ?? 0),
    );
    appendStat(finopsMetrics, "Abandonment Rate", formatPercent(data.abandonment_rate));
    appendStat(
      finopsMetrics,
      "Avg Convergence Loops",
      Number(data.avg_convergence_loops || 0).toFixed(2),
    );

    const cc = data.compiler_cache || {};
    finopsCompilerCache.replaceChildren();
    appendStat(finopsCompilerCache, "Entries", cc.entries ?? 0);
    appendStat(finopsCompilerCache, "Stored Bytes", formatBytes(cc.stored_bytes));
    appendStat(
      finopsCompilerCache,
      "Step Hits / Misses",
      String(cc.step_hits ?? 0) +
        " / " +
        String(cc.step_misses ?? 0) +
        " (" +
        formatPercent(cc.step_hit_ratio) +
        ")",
    );
    appendStat(
      finopsCompilerCache,
      "Remote Hits / Misses",
      String(cc.remote_hits ?? 0) +
        " / " +
        String(cc.remote_misses ?? 0) +
        " (" +
        formatPercent(cc.remote_hit_ratio) +
        ")",
    );
    appendStat(
      finopsCompilerCache,
      "Pool A Hits / Misses",
      String(cc.pool_a_hits ?? 0) + " / " + String(cc.pool_a_misses ?? 0),
    );
    appendStat(
      finopsCompilerCache,
      "Pool B Hits / Misses",
      String(cc.pool_b_hits ?? 0) + " / " + String(cc.pool_b_misses ?? 0),
    );

    const repoRows = [];
    for (const repo of Array.isArray(data.by_repo) ? data.by_repo : []) {
      const tr = el("tr");
      const th = el("th", "", repo.repo_id || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "", repo.runs ?? 0));
      tr.appendChild(
        el(
          "td",
          "",
          String(repo.passed_runs ?? 0) +
            " / " +
            String(repo.failed_runs ?? 0) +
            " / " +
            String(repo.blocked_runs ?? 0),
        ),
      );
      tr.appendChild(el("td", "", repo.tokens_saved ?? 0));
      tr.appendChild(el("td", "", repo.compute_vcpu_ms ?? 0));
      tr.appendChild(
        el(
          "td",
          "",
          String(repo.cache_hits_exact ?? 0) +
            "/" +
            String(repo.cache_hits_ast ?? 0) +
            "/" +
            String(repo.cache_misses ?? 0),
        ),
      );
      repoRows.push(tr);
    }
    finopsRepoTbody.replaceChildren(...repoRows);
    finopsEmpty.hidden = repoRows.length > 0;

    const agentRows = [];
    for (const agent of Array.isArray(data.by_agent) ? data.by_agent : []) {
      const tr = el("tr");
      const th = el("th", "", agent.actor_id || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "", agent.model_name || "-"));
      tr.appendChild(el("td", "", agent.runs ?? 0));
      tr.appendChild(
        el(
          "td",
          "",
          String(agent.passed_runs ?? 0) +
            " / " +
            String(agent.failed_runs ?? 0) +
            " / " +
            String(agent.blocked_runs ?? 0),
        ),
      );
      tr.appendChild(el("td", "", agent.tokens_saved ?? 0));
      tr.appendChild(el("td", "", agent.compute_vcpu_ms ?? 0));
      agentRows.push(tr);
    }
    finopsAgentTbody.replaceChildren(...agentRows);
    finopsAgentEmpty.hidden = agentRows.length > 0;
  }

  async function loadCluster(signal) {
    const data = await apiGetJson("/cluster/status", signal);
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
    appendStat(
      clusterSummary,
      "Slots (used/eff/max)",
      String(c.in_flight_slots ?? 0) +
        " / " +
        String(c.effective_slots ?? 0) +
        " / " +
        String(c.total_slots ?? 0),
    );
    appendStat(
      clusterSummary,
      "vCPUs (used/total)",
      String(c.used_vcpus ?? 0) + " / " + String(c.total_vcpus ?? 0),
    );
    appendStat(
      clusterSummary,
      "Memory MB (used/total)",
      String(c.used_memory_mb ?? 0) + " / " + String(c.total_memory_mb ?? 0),
    );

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
      tr.appendChild(
        el(
          "td",
          "",
          String(w.in_flight ?? 0) +
            "/" +
            String(w.effective_slots ?? 0) +
            "/" +
            String(w.max_slots ?? 0),
        ),
      );
      tr.appendChild(
        el("td", "", String(w.used_vcpus ?? 0) + "/" + String(w.capacity_vcpus ?? 0)),
      );
      tr.appendChild(
        el(
          "td",
          "",
          String(w.used_memory_mb ?? 0) + "/" + String(w.capacity_memory_mb ?? 0),
        ),
      );
      tr.appendChild(el("td", "", w.l1_cached_blobs ?? 0));
      rows.push(tr);
    }
    clusterTbody.replaceChildren(...rows);
    clusterEmpty.hidden = rows.length > 0;
  }

  function renderIdList(listEl, emptyEl, ids) {
    const items = (Array.isArray(ids) ? ids : []).map((id) => el("li", "", id));
    listEl.replaceChildren(...items);
    emptyEl.hidden = items.length > 0;
  }

  async function loadQueue(signal) {
    const data = await apiGetJson("/queue", signal);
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
    renderIdList(queueMergedList, queueMergedEmpty, merged);
    renderIdList(queueRejectedList, queueRejectedEmpty, rejected);
  }

  async function loadPoller(signal) {
    const data = await apiGetJson("/github/status", signal);
    pollerSummary.replaceChildren();
    if (!data || !data.enabled) {
      appendStat(pollerSummary, "Poller Mode", "Disabled");
      pollerPrsTbody.replaceChildren();
      pollerPrsEmpty.hidden = false;
      pollerEventsTbody.replaceChildren();
      pollerEventsEmpty.hidden = false;
      return;
    }
    const t = data.telemetry || {};
    appendStat(pollerSummary, "Poller Mode", "Enabled");
    appendStat(pollerSummary, "Auth Mode", t.auth_mode || "none");
    appendStat(
      pollerSummary,
      "Monitored Repos",
      Array.isArray(t.monitored_repos) && t.monitored_repos.length > 0
        ? t.monitored_repos.join(", ")
        : "-",
    );
    appendStat(pollerSummary, "Total Polls", t.total_polls ?? 0);
    appendStat(pollerSummary, "304 Not Modified Hits", t.not_modified_304_hits ?? 0);
    appendStat(pollerSummary, "Manual Reruns", t.manual_reruns_triggered ?? 0);
    appendStat(pollerSummary, "Last Poll", formatTimestamp(t.last_poll_unix_ms));
    appendStat(pollerSummary, "Rate-Limit Until", formatTimestamp(t.rate_limit_until_unix_ms));

    const prRows = [];
    for (const pr of Array.isArray(t.evaluated_prs) ? t.evaluated_prs : []) {
      const tr = el("tr");
      const th = el("th", "", pr.repo || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "", "#" + String(pr.pr_number ?? "-")));
      tr.appendChild(el("td", "", pr.head_sha || "-"));
      const runTd = el("td");
      runTd.appendChild(pr.run_id ? makeOpenRunButton(pr.run_id) : el("span", "", "-"));
      tr.appendChild(runTd);
      const stTd = el("td");
      stTd.appendChild(el("span", badgeClass(pr.state), pr.state || "-"));
      tr.appendChild(stTd);
      tr.appendChild(el("td", "", String(pr.latency_ms || 0) + " ms"));
      prRows.push(tr);
    }
    pollerPrsTbody.replaceChildren(...prRows);
    pollerPrsEmpty.hidden = prRows.length > 0;

    const evRows = [];
    for (const ev of Array.isArray(t.evaluated_events) ? t.evaluated_events : []) {
      const tr = el("tr");
      const th = el("th", "", ev.kind || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "", ev.repo || "-"));
      tr.appendChild(el("td", "", ev.reference || "-"));
      tr.appendChild(el("td", "", ev.head_sha || "-"));
      const runTd = el("td");
      runTd.appendChild(ev.run_id ? makeOpenRunButton(ev.run_id) : el("span", "", "-"));
      tr.appendChild(runTd);
      const stTd = el("td");
      stTd.appendChild(el("span", badgeClass(ev.state), ev.state || "-"));
      tr.appendChild(stTd);
      tr.appendChild(el("td", "", String(ev.latency_ms || 0) + " ms"));
      evRows.push(tr);
    }
    pollerEventsTbody.replaceChildren(...evRows);
    pollerEventsEmpty.hidden = evRows.length > 0;
  }

  async function loadScheduler(signal) {
    const data = await apiGetJson("/scheduler/status", signal);
    schedulerSummary.replaceChildren();
    if (!data || !data.enabled) {
      appendStat(schedulerSummary, "Scheduler Mode", "Disabled");
      schedulerRunsTbody.replaceChildren();
      schedulerEmpty.hidden = false;
      return;
    }
    const t = data.telemetry || {};
    appendStat(schedulerSummary, "Scheduler Mode", "Enabled");
    appendStat(schedulerSummary, "Total Ticks", t.total_ticks ?? 0);
    appendStat(schedulerSummary, "Triggered Runs", t.triggered_runs ?? 0);
    appendStat(schedulerSummary, "Last Tick", formatTimestamp(t.last_tick_unix_ms));

    const rows = [];
    for (const item of Array.isArray(t.recent_runs) ? t.recent_runs : []) {
      const tr = el("tr");
      const th = el("th", "", item.repo_id || "-");
      th.setAttribute("scope", "row");
      tr.appendChild(th);
      tr.appendChild(el("td", "", item.pipeline_name || "-"));
      const runTd = el("td");
      runTd.appendChild(item.run_id ? makeOpenRunButton(item.run_id) : el("span", "", "-"));
      tr.appendChild(runTd);
      const stTd = el("td");
      stTd.appendChild(el("span", badgeClass(item.state), item.state || "-"));
      tr.appendChild(stTd);
      tr.appendChild(el("td", "", formatTimestamp(item.triggered_at_unix_ms)));
      tr.appendChild(el("td", "", String(item.latency_ms || 0) + " ms"));
      rows.push(tr);
    }
    schedulerRunsTbody.replaceChildren(...rows);
    schedulerEmpty.hidden = rows.length > 0;
  }

  async function verifyAuditChain() {
    clearBanner(errorBanner);
    auditResult.replaceChildren(el("p", "meta-line", "Verifying SHA-256 hash chain..."));
    try {
      const data = await apiGetJson("/audit/verify");
      const grid = el("div", "summary-grid");
      const statusCard = el("div", "stat-card");
      statusCard.appendChild(el("p", "stat-label", "Chain Status"));
      const statusVal = el("p", "stat-value");
      const label = data && data.valid ? "VALID" : "INVALID";
      statusVal.appendChild(el("span", badgeClass(label), label));
      statusCard.appendChild(statusVal);
      grid.appendChild(statusCard);
      appendStat(grid, "Entries Verified", data && data.entries !== undefined ? data.entries : "-");
      appendStat(grid, "Verified At", new Date().toISOString().replace("T", " ").slice(0, 19) + "Z");
      const nodes = [grid];
      if (data && data.error) {
        nodes.push(el("p", "meta-line", "Error: " + String(data.error)));
      }
      auditResult.replaceChildren(...nodes);
    } catch (err) {
      if (isAbortError(err)) return;
      const msg = err instanceof Error ? err.message : String(err);
      auditResult.replaceChildren(el("p", "meta-line", "Verification failed: " + msg));
      setError(msg);
    }
  }

  async function refreshAll(options) {
    const opts = options && typeof options === "object" ? options : {};
    const isAuto = Boolean(opts.auto);
    const force = Boolean(opts.force);
    if (refreshInFlight && !force) return;
    if (refreshAbort) refreshAbort.abort();
    const myAbort = new AbortController();
    refreshAbort = myAbort;
    const seq = (refreshSeq += 1);
    refreshInFlight = true;
    const reqEpoch = authEpoch;
    const streamActive = Boolean(streamAbort || streamTimer !== null);
    if (!isAuto) {
      clearBanner(errorBanner);
    }
    mainContent.setAttribute("aria-busy", "true");
    try {
      const tasks = [
        loadRuns(myAbort.signal),
        loadFinOps(myAbort.signal),
        loadCluster(myAbort.signal),
        loadQueue(myAbort.signal),
        loadPoller(myAbort.signal),
        loadScheduler(myAbort.signal),
      ];
      if (activeRunId && !(isAuto && streamActive)) {
        tasks.push(
          loadRunDetail(activeRunId, { clearLog: false, signal: myAbort.signal }),
        );
      }
      const results = await Promise.allSettled(tasks);
      if (seq !== refreshSeq || myAbort.signal.aborted) {
        return;
      }
      const failures = [];
      let sawUnauthorized = false;
      for (const r of results) {
        if (r.status === "rejected") {
          if (isAbortError(r.reason)) continue;
          if (r.reason && r.reason.status === 401) {
            sawUnauthorized = true;
          }
          failures.push(r.reason instanceof Error ? r.reason.message : String(r.reason));
        }
      }
      if (reqEpoch !== authEpoch && !sawUnauthorized) {
        return;
      }
      if (failures.length > 0) {
        setError(
          sawUnauthorized
            ? "Unauthorized (401). Enter a valid Bearer token above and click Apply."
            : failures[0],
        );
      } else {
        const streamStillActive = Boolean(streamAbort || streamTimer !== null);
        if (!(isAuto && streamStillActive)) {
          setStatus("Telemetry refreshed at " + new Date().toISOString().slice(11, 19) + "Z.");
        }
      }
    } finally {
      if (refreshAbort === myAbort) {
        refreshAbort = null;
      }
      if (seq === refreshSeq) {
        refreshInFlight = false;
        mainContent.removeAttribute("aria-busy");
      }
    }
  }

  authForm.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const candidate = tokenInput.value.trim();
    if (!candidate) return;
    authEpoch += 1;
    bearerToken = candidate;
    authState = "checking";
    tokenInput.value = "";
    updateAuthStatus();
    refreshAll({ force: true });
  });

  clearTokenBtn.addEventListener("click", () => {
    authEpoch += 1;
    stopAutoRefresh();
    bearerToken = "";
    authState = "none";
    tokenInput.value = "";
    clearRenderedTelemetry();
    updateAuthStatus();
    refreshAll({ force: true });
  });

  refreshAllBtn.addEventListener("click", () => refreshAll());
  autoRefreshBtn.addEventListener("click", () => toggleAutoRefresh());
  dismissErrorBtn.addEventListener("click", () => clearBanner(errorBanner));

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !errorBanner.hidden) {
      clearBanner(errorBanner);
    }
  });

  runsFilterForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    runsPage = 1;
    clearBanner(errorBanner);
    try {
      await loadRuns();
    } catch (err) {
      if (isAbortError(err)) return;
      setError(err instanceof Error ? err.message : String(err));
    }
  });

  filterRunIdInput.addEventListener("input", () => {
    runsPage = 1;
    renderFilteredRuns();
  });

  runsLimitSelect.addEventListener("change", async () => {
    runsPage = 1;
    clearBanner(errorBanner);
    try {
      await loadRuns();
    } catch (err) {
      if (isAbortError(err)) return;
      setError(err instanceof Error ? err.message : String(err));
    }
  });

  runsPagePrev.addEventListener("click", () => {
    if (runsPage > 1) {
      runsPage -= 1;
      renderFilteredRuns();
    }
  });

  runsPageNext.addEventListener("click", () => {
    runsPage += 1;
    renderFilteredRuns();
  });

  logTailSelect.addEventListener("change", async () => {
    if (!activeRunId || !activeLogStepId) return;
    clearBanner(errorBanner);
    try {
      await loadStepLogs(activeRunId, activeLogStepId);
    } catch (err) {
      if (isAbortError(err)) return;
      setError(err instanceof Error ? err.message : String(err));
    }
  });

  logSearchInput.addEventListener("input", () => renderLogViewer());

  logLineNumbersBtn.addEventListener("click", () => {
    logLineNumbers = !logLineNumbers;
    logLineNumbersBtn.setAttribute("aria-pressed", logLineNumbers ? "true" : "false");
    renderLogViewer();
  });

  logWrapToggleBtn.addEventListener("click", () => {
    logWrap = !logWrap;
    logWrapToggleBtn.setAttribute("aria-pressed", logWrap ? "true" : "false");
    renderLogViewer();
  });

  logCopyBtn.addEventListener("click", () => {
    copyText(logViewer.textContent || "", "step log", logCopyBtn);
  });

  logDownloadBtn.addEventListener("click", () => {
    if (!activeLogRawText) {
      announceCopy("No step log loaded to download");
      return;
    }
    const blob = new Blob([activeLogRawText], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const safeRun = (activeRunId || "run").replace(/[^A-Za-z0-9._-]/g, "_");
    const safeStep = (activeLogStepId || "step").replace(/[^A-Za-z0-9._-]/g, "_");
    link.href = url;
    link.download = "sumex-" + safeRun + "-" + safeStep + ".log";
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  verifyAuditBtn.addEventListener("click", () => verifyAuditChain());

  runLookupForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const id = lookupRunInput.value.trim().replace(/\/+$/, "");
    if (!id) return;
    clearBanner(errorBanner);
    try {
      await openRunDetail(id, true);
    } catch (err) {
      if (isAbortError(err)) return;
      setError(err instanceof Error ? err.message : String(err));
    }
  });

  function resetRunDetailState() {
    abortRunDetailRequest();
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
    logSearchInput.value = "";
    clearActiveLog();
  }

  window.addEventListener("popstate", async () => {
    stopStream();
    clearBanner(errorBanner);
    const id = detectInitialRunId();
    if (id) {
      try {
        await openRunDetail(id, false);
      } catch (err) {
        if (isAbortError(err)) return;
        setError(err instanceof Error ? err.message : String(err));
      }
    } else {
      resetRunDetailState();
      selectTab(document.getElementById("tab-runs"), false);
    }
  });

  streamToggleBtn.addEventListener("click", () => {
    if (streamAbort || streamTimer !== null) {
      stopStream();
      setStatus("Live event stream stopped.");
    } else if (activeRunId) {
      startEventStream(activeRunId, false);
    }
  });

  window.addEventListener("hashchange", () => highlightStepFromHash(true));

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

  initThemeToggle();
  updateAuthStatus();
  const initialRunId = detectInitialRunId();
  if (initialRunId) {
    activeRunId = initialRunId;
    lookupRunInput.value = initialRunId;
    selectTab(document.getElementById("tab-run-detail"), false);
  }
  refreshAll().then(() => {
    if (initialRunId && activeRunId === initialRunId) {
      highlightStepFromHash(true);
    }
  });
})();
