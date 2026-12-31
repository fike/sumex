// SPDX-License-Identifier: Apache-2.0

"use strict";

(function attachSumexHomeLink() {
  const rightButtons = document.querySelector(".right-buttons");
  if (!rightButtons) return;

  const rootPrefix = typeof path_to_root === "string" ? path_to_root : "";
  const link = document.createElement("a");
  link.className = "sumex-home-link";
  link.href = `${rootPrefix}../`;
  link.setAttribute("title", "Return to Sumex landing page");

  const fullLabel = document.createElement("span");
  fullLabel.className = "sumex-home-full";
  fullLabel.textContent = "← Sumex Home";

  const shortLabel = document.createElement("span");
  shortLabel.className = "sumex-home-short";
  shortLabel.textContent = "← Home";

  link.append(fullLabel, shortLabel);
  rightButtons.prepend(link);
})();

(function initScrollablePreBlocks() {
  for (const pre of document.querySelectorAll("#mdbook-content main pre, #content main pre")) {
    if (pre.hasAttribute("tabindex")) continue;
    pre.tabIndex = 0;
    pre.setAttribute("role", "region");
    pre.setAttribute("aria-label", "Code example");
  }
})();

function summarizeCaption(text) {
  const cleaned = text.replace(/\s+/g, " ").trim();
  if (cleaned.length <= 92) return cleaned;
  const firstSentence = cleaned.split(/[.!?](?:\s|$)/)[0];
  if (firstSentence.length > 0 && firstSentence.length <= 92) {
    return firstSentence;
  }
  const clipped = cleaned.slice(0, 91);
  const lastSpace = clipped.lastIndexOf(" ");
  return `${(lastSpace > 48 ? clipped.slice(0, lastSpace) : clipped).trimEnd()}…`;
}

(function initDocChartZoom() {
  const images = Array.from(
    document.querySelectorAll("#mdbook-content main img[src], #content main img[src]"),
  ).filter((img) => /\.svg(?:[?#]|$)/i.test(img.getAttribute("src") || ""));
  if (images.length === 0) return;

  const dialog = document.createElement("dialog");
  dialog.className = "sumex-zoom-dialog";
  dialog.setAttribute("closedby", "any");
  dialog.setAttribute("aria-labelledby", "sumex-zoom-title");

  const header = document.createElement("div");
  header.className = "sumex-zoom-header";

  const titleEl = document.createElement("h2");
  titleEl.id = "sumex-zoom-title";
  titleEl.className = "sumex-zoom-title";
  titleEl.textContent = "Diagram";

  const actions = document.createElement("div");
  actions.className = "sumex-zoom-actions";

  const scaleBtn = document.createElement("button");
  scaleBtn.type = "button";
  scaleBtn.className = "sumex-zoom-btn";
  scaleBtn.setAttribute("aria-pressed", "false");
  scaleBtn.textContent = "150% Detail";

  const rawLink = document.createElement("a");
  rawLink.className = "sumex-zoom-btn";
  rawLink.target = "_blank";
  rawLink.rel = "noopener noreferrer";
  rawLink.textContent = "Open SVG";

  const closeForm = document.createElement("form");
  closeForm.method = "dialog";
  closeForm.className = "sumex-zoom-close-form";

  const closeBtn = document.createElement("button");
  closeBtn.type = "submit";
  closeBtn.className = "sumex-zoom-btn";
  closeBtn.autofocus = true;
  closeBtn.textContent = "Close [Esc]";

  closeForm.append(closeBtn);
  closeForm.addEventListener("submit", (event) => {
    // mdBook's searcher.js cancels all document-level submit events via
    // preventDefault(); stop bubbling so native <form method="dialog"> closes.
    event.stopPropagation();
  });
  actions.append(scaleBtn, rawLink, closeForm);
  header.append(titleEl, actions);

  const stage = document.createElement("div");
  stage.className = "sumex-zoom-stage";
  stage.tabIndex = 0;
  stage.setAttribute("role", "region");
  stage.setAttribute("aria-labelledby", "sumex-zoom-title");

  const zoomImg = document.createElement("img");
  zoomImg.className = "sumex-zoom-img";
  zoomImg.alt = "";
  stage.append(zoomImg);

  dialog.append(header, stage);
  document.body.append(dialog);

  if (typeof dialog.showModal !== "function") return;

  function setMagnified(magnified) {
    if (magnified) {
      stage.setAttribute("data-magnified", "true");
      scaleBtn.setAttribute("aria-pressed", "true");
      scaleBtn.textContent = "Fit to Screen";
    } else {
      stage.removeAttribute("data-magnified");
      scaleBtn.setAttribute("aria-pressed", "false");
      scaleBtn.textContent = "150% Detail";
      stage.scrollLeft = 0;
      stage.scrollTop = 0;
    }
  }

  function openImage(img, invoker) {
    const label = (img.getAttribute("alt") || "Diagram").trim();
    titleEl.textContent = summarizeCaption(label);
    zoomImg.src = img.currentSrc || img.src;
    zoomImg.alt = label;
    rawLink.href = img.getAttribute("src") || img.src;
    setMagnified(false);

    if (invoker instanceof HTMLElement) {
      invoker.focus({ preventScroll: true });
    }
    dialog.showModal();
  }

  document.documentElement.addEventListener("keydown", (event) => {
    if (!dialog.open) return;
    if (event.key === "Escape") {
      // Stop mdBook's searcher.js from calling preventDefault() on Escape,
      // preserving native <dialog> CloseWatcher dismissal and focus return.
      event.stopPropagation();
      return;
    }
    if (
      !event.altKey &&
      !event.ctrlKey &&
      !event.metaKey &&
      (event.key === "ArrowLeft" ||
        event.key === "ArrowRight" ||
        event.key === "?" ||
        event.key === "s" ||
        event.key === "/")
    ) {
      // Prevent mdBook chapter navigation, search, and help shortcuts from
      // firing behind the open modal while keeping native stage scrolling.
      event.stopPropagation();
    }
  });

  for (const img of images) {
    if (!img.isConnected || img.closest("a, button, .sumex-chart-figure, .img-wrapper")) continue;

    const checkboxLabel = img.closest("label.checkbox-label");
    const mountTarget =
      checkboxLabel && checkboxLabel.querySelector("input.checkbox-img")
        ? checkboxLabel
        : img;

    const label = (img.getAttribute("alt") || "Diagram").trim();
    const figure = document.createElement("figure");
    figure.className = "sumex-chart-figure";

    const trigger = document.createElement("button");
    trigger.type = "button";
    trigger.className = "sumex-chart-trigger";
    trigger.setAttribute("aria-label", `Zoom figure: ${label}`);

    const caption = document.createElement("figcaption");
    caption.className = "sumex-chart-bar";

    const capText = document.createElement("span");
    capText.textContent = summarizeCaption(label);

    const hint = document.createElement("span");
    hint.className = "sumex-chart-hint";
    hint.textContent = "+ Click to zoom";

    caption.append(capText, hint);

    const parent = mountTarget.parentElement;
    if (!parent) continue;
    const replaceWrapperP =
      parent.tagName === "P" &&
      Array.from(parent.childNodes).every(
        (node) =>
          node === mountTarget ||
          (node.nodeType === Node.TEXT_NODE && node.textContent.trim() === ""),
      );
    trigger.append(img);
    figure.append(trigger, caption);
    if (replaceWrapperP) {
      parent.replaceWith(figure);
    } else {
      mountTarget.replaceWith(figure);
    }

    trigger.addEventListener("click", () => openImage(img, trigger));
    caption.addEventListener("click", () => {
      const selection = window.getSelection();
      if (selection && selection.toString().trim().length > 0) return;
      openImage(img, trigger);
    });
  }

  scaleBtn.addEventListener("click", () => {
    setMagnified(stage.getAttribute("data-magnified") !== "true");
  });

  stage.addEventListener("click", (event) => {
    if (event.target instanceof Element && event.target.closest("a, button")) return;
    const selection = window.getSelection();
    if (selection && selection.toString().trim().length > 0) return;
    setMagnified(stage.getAttribute("data-magnified") !== "true");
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
})();
