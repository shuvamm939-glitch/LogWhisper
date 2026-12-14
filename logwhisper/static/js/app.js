(() => {
  "use strict";

  const root = document.documentElement;
  const storageKey = "logwhisper-theme";
  const getSavedTheme = () => {
    try {
      return localStorage.getItem(storageKey);
    } catch (_error) {
      return null;
    }
  };
  const savedTheme = getSavedTheme();
  if (savedTheme === "dark" || savedTheme === "light") root.dataset.theme = savedTheme;

  document.querySelectorAll("[data-theme-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
      try {
        localStorage.setItem(storageKey, root.dataset.theme);
      } catch (_error) {
        // Theme still works for this page when storage is unavailable.
      }
    });
  });

  const menuButton = document.querySelector("[data-menu-toggle]");
  const closeMenu = () => {
    document.body.classList.remove("menu-open");
    menuButton?.setAttribute("aria-expanded", "false");
  };
  menuButton?.addEventListener("click", () => {
    const open = document.body.classList.toggle("menu-open");
    menuButton.setAttribute("aria-expanded", String(open));
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeMenu();
  });
  document.querySelector("[data-menu-close]")?.addEventListener("click", closeMenu);
  document.querySelectorAll(".sidebar .nav-link").forEach((link) => link.addEventListener("click", closeMenu));

  document.querySelectorAll("[data-activity-chart]").forEach((chart) => {
    const bars = [...chart.querySelectorAll(".activity-column")];
    const max = Math.max(1, ...bars.map((bar) => Number(bar.dataset.count) || 0));
    bars.forEach((bar) => {
      const value = Number(bar.dataset.count) || 0;
      bar.querySelector(".activity-bar").style.height = `${Math.max(3, (value / max) * 100)}%`;
    });
  });
  const severityBars = [...document.querySelectorAll(".severity-fill")];
  const maxSeverity = Math.max(1, ...severityBars.map((bar) => Number(bar.dataset.count) || 0));
  severityBars.forEach((bar) => {
    bar.style.width = `${(Number(bar.dataset.count) / maxSeverity) * 100}%`;
  });

  const search = document.querySelector("[data-explorer-search]");
  const severityFilter = document.querySelector("[data-severity-filter]");
  const errorItems = [...document.querySelectorAll(".error-item")];
  const resultCount = document.querySelector("[data-result-count]");
  const noMatches = document.querySelector("[data-explorer-empty]");
  const filterErrors = () => {
    const term = search?.value.trim().toLocaleLowerCase() || "";
    const level = severityFilter?.value.toLocaleLowerCase() || "";
    let shown = 0;
    errorItems.forEach((item) => {
      const levels = (item.dataset.severities || item.dataset.severity).split(",");
      const visible = (!term || item.dataset.searchText.includes(term)) && (!level || levels.includes(level));
      item.hidden = !visible;
      if (visible) shown += 1;
    });
    if (resultCount) resultCount.textContent = `${shown} pattern${shown === 1 ? "" : "s"}`;
    if (noMatches) noMatches.hidden = shown !== 0;
  };
  search?.addEventListener("input", filterErrors);
  severityFilter?.addEventListener("change", filterErrors);

  const form = document.querySelector("[data-analysis-form]");
  if (!form) return;

  const fileInput = form.querySelector("[data-file-input]");
  const fileLabel = form.querySelector("[data-file-label]");
  const dropZone = form.querySelector("[data-drop-zone]");
  const progress = document.querySelector("[data-progress-panel]");
  const errorBox = document.querySelector("[data-analysis-error]");
  const resultPanel = document.querySelector("[data-analysis-result]");
  const submitButton = form.querySelector("[data-submit-button]");

  const showError = (message) => {
    errorBox.textContent = message;
    errorBox.hidden = false;
    errorBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
  };
  const setFile = (file) => {
    if (!file) return;
    const allowed = /\.(log|txt|json)$/i.test(file.name);
    if (!allowed) {
      fileInput.value = "";
      fileLabel.textContent = "Drop a log file here, or browse";
      showError("Choose a .log, .txt, or .json file.");
      return;
    }
    fileLabel.textContent = file.name;
    errorBox.hidden = true;
  };
  fileInput?.addEventListener("change", () => setFile(fileInput.files[0]));
  dropZone?.addEventListener("click", (event) => {
    if (event.target !== fileInput) fileInput?.click();
  });
  dropZone?.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      fileInput?.click();
    }
  });
  ["dragenter", "dragover"].forEach((eventName) => dropZone?.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropZone.classList.add("is-dragging");
  }));
  ["dragleave", "drop"].forEach((eventName) => dropZone?.addEventListener(eventName, (event) => {
    event.preventDefault();
    dropZone.classList.remove("is-dragging");
  }));
  dropZone?.addEventListener("drop", (event) => {
    const [file] = event.dataTransfer.files;
    if (!file) return;
    const transfer = new DataTransfer();
    transfer.items.add(file);
    fileInput.files = transfer.files;
    setFile(file);
  });

  const addMetric = (container, label, value, hint) => {
    const card = document.createElement("article");
    card.className = "metric-card";
    const title = document.createElement("div");
    title.className = "metric-label";
    title.textContent = label;
    const number = document.createElement("div");
    number.className = "metric-value";
    number.textContent = Number(value).toLocaleString();
    const footer = document.createElement("div");
    footer.className = "metric-foot";
    footer.textContent = hint;
    card.append(title, number, footer);
    container.append(card);
  };

  const renderResult = (data) => {
    const errors = (data.severity_counts.ERROR || 0) + (data.severity_counts.CRITICAL || 0);
    const warnings = data.severity_counts.WARNING || 0;
    document.querySelector("[data-result-title]").textContent = data.source;
    document.querySelector("[data-result-subtitle]").textContent = `${data.scanned_lines.toLocaleString()} scanned · ${data.matched_lines.toLocaleString()} matched filters · ${data.generated_at}`;
    document.querySelector("[data-result-report]").href = `/reports#report-${encodeURIComponent(data.id)}`;
    document.querySelector("[data-result-explorer]").href = `/explorer?id=${encodeURIComponent(data.id)}`;

    const metrics = document.querySelector("[data-result-metrics]");
    metrics.replaceChildren();
    addMetric(metrics, "Events scanned", data.scanned_lines, `${data.matched_lines.toLocaleString()} matched selected filters`);
    addMetric(metrics, "Errors", errors, `${data.severity_counts.CRITICAL || 0} critical · ${data.severity_counts.ERROR || 0} error`);
    addMetric(metrics, "Warnings", warnings, "In the filtered result");
    addMetric(metrics, "Patterns", data.error_groups.length, data.group_limit_reached ? "Pattern retention limit reached" : "Recurring warning and error groups");

    const patternList = document.querySelector("[data-result-pattern-list]");
    patternList.replaceChildren();
    document.querySelector("[data-result-pattern-summary]").textContent = data.group_limit_reached ? "Top recurring patterns · additional unique patterns were capped" : `${data.error_groups.length} grouped warning and error patterns`;
    if (!data.error_groups.length) {
      const empty = document.createElement("div");
      empty.className = "empty-inline";
      empty.textContent = "No warning or error patterns matched these filters.";
      patternList.append(empty);
    }
    data.error_groups.slice(0, 8).forEach((group) => {
      const row = document.createElement("div");
      row.className = "result-pattern";
      const desc = document.createElement("div");
      const type = document.createElement("strong");
      type.textContent = group.error_type;
      const fingerprint = document.createElement("code");
      fingerprint.textContent = group.fingerprint;
      desc.append(type, fingerprint);
      const count = document.createElement("span");
      count.className = "occurrence-count";
      count.textContent = `${group.count.toLocaleString()}×`;
      const link = document.createElement("a");
      link.href = `/explorer?id=${encodeURIComponent(data.id)}`;
      link.textContent = "Inspect →";
      row.append(desc, count, link);
      patternList.append(row);
    });
    resultPanel.hidden = false;
    resultPanel.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    errorBox.hidden = true;
    resultPanel.hidden = true;
    if (!fileInput.files.length) {
      showError("Choose a log file before starting the analysis.");
      return;
    }
    submitButton.disabled = true;
    submitButton.querySelector("span").textContent = "Analyzing…";
    progress.hidden = false;
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "X-CSRF-Token": document.querySelector('meta[name="csrf-token"]').content },
        body: new FormData(form),
        credentials: "same-origin",
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "The log could not be analyzed.");
      renderResult(data);
    } catch (error) {
      showError(error instanceof Error ? error.message : "The log could not be analyzed. Try again.");
    } finally {
      progress.hidden = true;
      submitButton.disabled = false;
      submitButton.querySelector("span").textContent = "Start analysis";
    }
  });
})();
