// SPDX-License-Identifier: Apache-2.0

"use strict";

/* 1. Responsive Site Navigation (inline vs. native popover) */
function initSiteNav() {
  const header = document.querySelector(".site-header");
  const inner = header?.querySelector(".header-inner");
  const menu = document.getElementById("site-menu");
  const menuButton = header?.querySelector(".menu-button");
  if (!header || !inner || !menu) return;

  const supportsPopover = Object.hasOwn(HTMLElement.prototype, "popover");

  function setMenuExpanded(expanded) {
    if (menuButton) {
      menuButton.setAttribute("aria-expanded", String(Boolean(expanded)));
    }
  }

  let lastMeasuredWidth = 0;

  function syncLayout() {
    const isCurrentlyWide = header.classList.contains("is-wide");
    const currentWidth = header.getBoundingClientRect().width;
    if (!isCurrentlyWide && currentWidth <= lastMeasuredWidth && lastMeasuredWidth > 0) {
      return;
    }

    const wasOpen =
      supportsPopover &&
      !isCurrentlyWide &&
      typeof menu.matches === "function" &&
      menu.matches(":popover-open");

    header.classList.add("is-measuring", "is-wide");
    const fits = !supportsPopover || inner.scrollWidth <= inner.clientWidth;
    lastMeasuredWidth = currentWidth;

    if (fits) {
      menu.removeAttribute("popover");
      setMenuExpanded(false);
    } else {
      header.classList.remove("is-wide");
      menu.setAttribute("popover", "auto");
      if (wasOpen && typeof menu.showPopover === "function") {
        try {
          menu.showPopover();
          setMenuExpanded(true);
        } catch {
          setMenuExpanded(false);
        }
      } else {
        setMenuExpanded(false);
      }
    }

    requestAnimationFrame(() => {
      header.classList.remove("is-measuring");
    });
  }

  menu.addEventListener("toggle", (event) => {
    setMenuExpanded(event.newState === "open");
  });

  if (typeof ResizeObserver === "function") {
    const observer = new ResizeObserver(() => syncLayout());
    observer.observe(header);
    observer.observe(menu);
  }
  if (document.fonts && typeof document.fonts.ready?.then === "function") {
    document.fonts.ready.then(() => {
      lastMeasuredWidth = 0;
      syncLayout();
    });
  }
  menu.addEventListener("click", (event) => {
    const link = event.target instanceof Element ? event.target.closest('a[href^="#"]') : null;
    if (!link || !supportsPopover || header.classList.contains("is-wide")) return;
    if (
      typeof menu.matches === "function" &&
      menu.matches(":popover-open") &&
      typeof menu.hidePopover === "function"
    ) {
      try {
        menu.hidePopover();
      } catch {
        // Ignore if top-layer state transitioned concurrently.
      }
    }
  });
  syncLayout();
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
  });

  window.addEventListener("storage", (event) => {
    if (event.key !== "color-scheme") return;
    const val = event.newValue;
    meta.setAttribute("content", val === "light" || val === "dark" ? val : "light dark");
  });
}

/* 3. Workflow Tabs (single scrollable row + hidden="until-found" + horizontal scroll cues) */
function initWorkflowTabs() {
  const tablist = document.querySelector('.tabs [role="tablist"], .tabs [focusgroup]');
  if (!tablist) return;

  const tablistWrap = tablist.closest(".tablist-wrap");
  const tabs = Array.from(tablist.querySelectorAll('button[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('.tabs [role="tabpanel"]'));
  if (tabs.length === 0 || panels.length === 0) return;

  const prefersReducedMotion =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const needsFadeClassFallback =
    prefersReducedMotion ||
    typeof CSS !== "object" ||
    typeof CSS.supports !== "function" ||
    !CSS.supports("animation-timeline", "scroll()");

  if (typeof IntersectionObserver === "function" && tabs.length > 0) {
    const firstTab = tabs[0];
    const lastTab = tabs[tabs.length - 1];
    const edgeObserver = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          const hasMore = entry.intersectionRatio < 0.99;
          if (entry.target === firstTab) {
            if (tablistWrap) tablistWrap.classList.toggle("has-more-start", hasMore);
            if (needsFadeClassFallback) tablist.classList.toggle("more-start", hasMore);
          } else if (entry.target === lastTab) {
            if (tablistWrap) tablistWrap.classList.toggle("has-more-end", hasMore);
            if (needsFadeClassFallback) tablist.classList.toggle("more-end", hasMore);
          }
        }
      },
      { root: tablist, threshold: [0, 0.99, 1], rootMargin: "1px" },
    );
    edgeObserver.observe(firstTab);
    edgeObserver.observe(lastTab);
  }

  function scrollTabHorizontally(list, tab) {
    const listRect = list.getBoundingClientRect();
    const tabRect = tab.getBoundingClientRect();
    let targetLeft = list.scrollLeft;
    if (tabRect.left < listRect.left) {
      targetLeft -= listRect.left - tabRect.left + 12;
    } else if (tabRect.right > listRect.right) {
      targetLeft += tabRect.right - listRect.right + 12;
    } else {
      return;
    }
    const reduce =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    list.scrollTo({
      left: Math.max(0, targetLeft),
      behavior: reduce ? "auto" : "smooth",
    });
  }

  function selectTab(selectedTab, { focus = false, scroll = false } = {}) {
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

    if (scroll) {
      scrollTabHorizontally(tablist, selectedTab);
    }
    if (focus) {
      selectedTab.focus({ preventScroll: true });
    }
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab, { scroll: true }));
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
        selectTab(tabs[nextIdx], { focus: true, scroll: true });
      }
    });
  }

  for (const panel of panels) {
    panel.addEventListener("beforematch", () => {
      const ownerId = panel.getAttribute("aria-labelledby");
      const matchingTab = tabs.find((t) => t.id === ownerId);
      if (matchingTab) selectTab(matchingTab, { scroll: true });
    });
  }

  const initialTab = tabs.find((t) => t.getAttribute("aria-selected") === "true") || tabs[0];
  selectTab(initialTab, { focus: false, scroll: false });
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

  function copyViaTextareaFallback(text) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.cssText = "position: fixed; inset-inline-start: -9999px; inset-block-start: 0; opacity: 0;";
    document.body.append(area);
    try {
      area.focus({ preventScroll: true });
      area.select();
      return typeof document.execCommand === "function" && document.execCommand("copy");
    } catch {
      return false;
    } finally {
      area.remove();
    }
  }

  async function copyFromTarget(button, target) {
    if (!target) return;
    const text = target.matches("input, textarea")
      ? target.value.trim()
      : (target.innerText || target.textContent || "").trim();
    if (!text) return;

    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        report(button, true);
        return;
      } catch {
        // Fall through to textarea fallback for restricted or non-HTTPS origins.
      }
    }
    report(button, copyViaTextareaFallback(text));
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
