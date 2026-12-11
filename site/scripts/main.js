// SPDX-License-Identifier: Apache-2.0

"use strict";

/* 1. Responsive Site Navigation (inline vs. native popover) */
function initSiteNav() {
  const header = document.querySelector(".site-header");
  const inner = header?.querySelector(".header-inner");
  const menu = document.getElementById("site-menu");
  if (!header || !inner || !menu) return;

  let lastMeasuredWidth = 0;

  function syncLayout() {
    const isCurrentlyWide = header.classList.contains("is-wide");
    const currentWidth = header.getBoundingClientRect().width;
    if (!isCurrentlyWide && currentWidth <= lastMeasuredWidth && lastMeasuredWidth > 0) {
      return;
    }

    const wasOpen = !isCurrentlyWide && typeof menu.matches === "function" && menu.matches(":popover-open");

    header.classList.add("is-measuring", "is-wide");
    const fits = inner.scrollWidth <= inner.clientWidth;
    lastMeasuredWidth = currentWidth;

    if (fits) {
      menu.removeAttribute("popover");
    } else {
      header.classList.remove("is-wide");
      menu.setAttribute("popover", "auto");
      if (wasOpen && typeof menu.showPopover === "function") {
        try {
          menu.showPopover();
        } catch {
          // Ignore if top-layer state transitioned concurrently.
        }
      }
    }

    requestAnimationFrame(() => {
      header.classList.remove("is-measuring");
    });
  }

  if (typeof ResizeObserver === "function") {
    const observer = new ResizeObserver(() => syncLayout());
    observer.observe(header);
    observer.observe(menu);
  }
  syncLayout();

  if (!Object.hasOwn(HTMLElement.prototype, "popover")) {
    import("https://unpkg.com/@oddbird/popover-polyfill@latest/dist/popover.min.js").catch(() => {});
  }
}

/* 2. Two-State Color Scheme Override (light / dark / system sync) */
function initThemeToggle() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const button = document.getElementById("theme-toggle");
  if (!meta || !button) return;

  const media = window.matchMedia("(prefers-color-scheme: dark)");

  function systemScheme() {
    return media.matches ? "dark" : "light";
  }

  function renderedScheme() {
    const content = meta.getAttribute("content");
    return content === "light" || content === "dark" ? content : systemScheme();
  }

  function syncButtonLabel() {
    const next = renderedScheme() === "dark" ? "light" : "dark";
    button.setAttribute("aria-label", `Switch to ${next} color scheme`);
    button.setAttribute("aria-pressed", String(meta.getAttribute("content") === "dark"));
  }

  button.addEventListener("click", () => {
    const target = renderedScheme() === "dark" ? "light" : "dark";
    if (target === systemScheme()) {
      try {
        localStorage.removeItem("color-scheme");
      } catch {
        // Ignore storage errors in restricted contexts.
      }
      meta.setAttribute("content", "light dark");
    } else {
      try {
        localStorage.setItem("color-scheme", target);
      } catch {
        // Ignore storage errors in restricted contexts.
      }
      meta.setAttribute("content", target);
    }
    syncButtonLabel();
  });

  window.addEventListener("storage", (event) => {
    if (event.key !== "color-scheme") return;
    const val = event.newValue;
    meta.setAttribute("content", val === "light" || val === "dark" ? val : "light dark");
    syncButtonLabel();
  });

  media.addEventListener("change", syncButtonLabel);
  syncButtonLabel();
}

/* 3. Workflow Tabs (single scrollable row + hidden="until-found" + IntersectionObserver fade fallback) */
function initWorkflowTabs() {
  const tablist = document.querySelector('.tabs [role="tablist"], .tabs [focusgroup]');
  if (!tablist) return;

  const tabs = Array.from(tablist.querySelectorAll('button[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('.tabs [role="tabpanel"]'));
  if (tabs.length === 0 || panels.length === 0) return;

  if (typeof CSS === "object" && typeof CSS.supports === "function" && !CSS.supports("animation-timeline", "scroll()")) {
    const startSentinel = document.createElement("span");
    const endSentinel = document.createElement("span");
    for (const sentinel of [startSentinel, endSentinel]) {
      sentinel.setAttribute("aria-hidden", "true");
      sentinel.style.cssText = "flex: 0 0 1px; min-inline-size: 1px; min-block-size: 1px; pointer-events: none;";
    }
    tablist.prepend(startSentinel);
    tablist.append(endSentinel);

    if (typeof IntersectionObserver === "function") {
      const fadeObserver = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            tablist.classList.toggle(
              entry.target === startSentinel ? "more-start" : "more-end",
              !entry.isIntersecting,
            );
          }
        },
        { root: tablist, threshold: 0, rootMargin: "1px" },
      );
      fadeObserver.observe(startSentinel);
      fadeObserver.observe(endSentinel);
    }
  }

  function selectTab(selectedTab, shouldFocus = false) {
    for (const tab of tabs) {
      const active = tab === selectedTab;
      tab.setAttribute("aria-selected", String(active));
      tab.setAttribute("role", "tab");
      tab.toggleAttribute("focusgroupstart", active);
      tab.tabIndex = active ? 0 : -1;
    }

    for (const panel of panels) {
      const ownerId = panel.getAttribute("aria-labelledby");
      const active = ownerId === selectedTab.id;
      if (active) {
        panel.removeAttribute("hidden");
        panel.tabIndex = 0;
      } else {
        panel.hidden = "until-found";
        panel.removeAttribute("tabindex");
      }
    }

    selectedTab.scrollIntoView({ block: "nearest", inline: "nearest" });
    if (shouldFocus) {
      selectedTab.focus({ preventScroll: true });
    }
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", (event) => {
      const idx = tabs.indexOf(tab);
      if (idx === -1) return;
      let nextIdx = -1;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") nextIdx = (idx + 1) % tabs.length;
      else if (event.key === "ArrowLeft" || event.key === "ArrowUp") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") nextIdx = 0;
      else if (event.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx !== -1) {
        event.preventDefault();
        selectTab(tabs[nextIdx], true);
      }
    });
  }

  for (const panel of panels) {
    panel.addEventListener("beforematch", () => {
      const ownerId = panel.getAttribute("aria-labelledby");
      const matchingTab = tabs.find((t) => t.id === ownerId);
      if (matchingTab) selectTab(matchingTab);
    });
  }

  const initialTab = tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
  selectTab(initialTab);
}

/* 4. Declarative Copy Buttons (Invoker Commands + Async Clipboard) */
function initCopyButtons() {
  const timers = new WeakMap();
  let lastMessage = "";

  function report(button, ok) {
    const tip = button.nextElementSibling;
    if (!tip) return;
    clearTimeout(timers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");

    let message = ok ? "Copied" : "Copy failed";
    if (message === lastMessage) {
      message += "\u00A0";
    }
    lastMessage = message;

    tip.textContent = "";
    void button.offsetWidth;
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    requestAnimationFrame(() => {
      tip.textContent = message;
    });

    timers.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        tip.textContent = "";
      }, 2000),
    );
  }

  async function copyFromTarget(button, target) {
    if (!target) return;
    const text = target.matches("input, textarea")
      ? target.value.trim()
      : (target.innerText || target.textContent || "").trim();
    if (!text) return;

    try {
      await navigator.clipboard.writeText(text);
      report(button, true);
    } catch {
      report(button, false);
    }
  }

  document.addEventListener(
    "command",
    (event) => {
      if (typeof event.command === "string" && event.command.startsWith("--copy")) {
        copyFromTarget(event.source, event.target);
      }
    },
    true,
  );

  if (!("CommandEvent" in window)) {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented) return;
      const button = event.target instanceof Element ? event.target.closest('button[command^="--copy"]') : null;
      if (!button) return;
      const targetId = button.getAttribute("commandfor");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) copyFromTarget(button, target);
    });
  }
}

/* 5. Benchmark Chart Zoom Lightbox (Native <dialog> + Cloned Telemetry) */
function initChartZoom() {
  const dialog = document.getElementById("chart-zoom-dialog");
  const titleEl = document.getElementById("chart-zoom-title");
  const statusEl = document.getElementById("chart-zoom-status");
  const stageEl = document.getElementById("chart-zoom-stage");
  const scaleBtn = document.getElementById("chart-zoom-scale");
  if (!dialog || !titleEl || !statusEl || !stageEl || !scaleBtn) return;
  if (typeof dialog.showModal !== "function") return;

  function setMagnified(magnified) {
    if (magnified) {
      dialog.setAttribute("data-magnified", "true");
      stageEl.setAttribute("data-magnified", "true");
      scaleBtn.setAttribute("aria-pressed", "true");
      scaleBtn.textContent = "Standard Width";
    } else {
      dialog.removeAttribute("data-magnified");
      stageEl.removeAttribute("data-magnified");
      scaleBtn.setAttribute("aria-pressed", "false");
      scaleBtn.textContent = "Full Width";
      stageEl.scrollLeft = 0;
      stageEl.scrollTop = 0;
    }
  }

  function openChart(plate, invoker) {
    const title = plate.querySelector(".plate-title");
    const status = plate.querySelector(".plate-status");
    const legend = plate.querySelector(".chart-legend");
    const list = plate.querySelector(".chart-list");
    const footer = plate.querySelector(".plate-footer");
    if (!list) return;

    titleEl.textContent = title ? title.textContent : "BENCHMARK CHART";
    statusEl.textContent = status ? status.textContent : "";
    statusEl.hidden = !statusEl.textContent;

    const canvas = document.createElement("div");
    canvas.className = "chart-zoom-canvas";
    if (legend) canvas.append(legend.cloneNode(true));
    canvas.append(list.cloneNode(true));
    if (footer) canvas.append(footer.cloneNode(true));

    stageEl.replaceChildren(canvas);
    setMagnified(false);

    if (invoker instanceof HTMLElement) {
      invoker.focus({ preventScroll: true });
    }
    dialog.showModal();
  }

  for (const btn of document.querySelectorAll(".chart-zoom-btn[data-zoom-target]")) {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-zoom-target");
      const plate = targetId ? document.getElementById(targetId) : null;
      if (plate) openChart(plate, btn);
    });
  }

  for (const plate of document.querySelectorAll(".chart-plate[data-zoomable-chart]")) {
    plate.addEventListener("click", (event) => {
      if (event.target instanceof Element && event.target.closest("a, button")) return;
      const selection = window.getSelection();
      if (selection && selection.toString().trim().length > 0) return;
      const btn = plate.querySelector(".chart-zoom-btn[data-zoom-target]");
      openChart(plate, btn);
    });
  }

  scaleBtn.addEventListener("click", () => {
    setMagnified(stageEl.getAttribute("data-magnified") !== "true");
  });

  stageEl.addEventListener("click", (event) => {
    if (event.target instanceof Element && event.target.closest("a, button")) return;
    const selection = window.getSelection();
    if (selection && selection.toString().trim().length > 0) return;
    setMagnified(stageEl.getAttribute("data-magnified") !== "true");
  });

  dialog.addEventListener("close", () => {
    dialog.returnValue = "";
    setMagnified(false);
  });

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const isOutside = (event) => {
      const rect = dialog.getBoundingClientRect();
      return (
        event.clientX < rect.left ||
        event.clientX > rect.right ||
        event.clientY < rect.top ||
        event.clientY > rect.bottom
      );
    };
    let pressedOutside = false;
    dialog.addEventListener("pointerdown", (event) => {
      pressedOutside = isOutside(event);
    });
    dialog.addEventListener("pointerup", (event) => {
      if (pressedOutside && isOutside(event)) {
        dialog.close();
      }
      pressedOutside = false;
    });
  }
}

initSiteNav();
initThemeToggle();
initWorkflowTabs();
initCopyButtons();
initChartZoom();
