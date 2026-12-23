(function () {
    "use strict";

    const Detector = window.PhishingDetector;
    const HISTORY_KEY = "phishing_url_detector_history_v1";
    const MAX_HISTORY = 30;
    const RING_CIRCUMFERENCE = 2 * Math.PI * 50;

    let currentResult = null;
    let currentCheckFilter = "all";
    let bulkResults = [];
    let currentBulkFilter = "all";

    // DOM elements
    const tabBtns = {
        single: document.getElementById("tabSingle"),
        bulk: document.getElementById("tabBulk"),
        history: document.getElementById("tabHistory")
    };
    const panels = {
        single: document.getElementById("panelSingle"),
        bulk: document.getElementById("panelBulk"),
        history: document.getElementById("panelHistory")
    };
    const historyBadge = document.getElementById("historyBadge");

    const urlForm = document.getElementById("urlForm");
    const urlInput = document.getElementById("urlInput");
    const clearBtn = document.getElementById("clearBtn");
    const pasteBtn = document.getElementById("pasteBtn");
    const formError = document.getElementById("formError");
    const sampleChips = document.getElementById("sampleChips");
    const emptyState = document.getElementById("emptyState");
    const resultContainer = document.getElementById("resultContainer");

    const ringProgress = document.getElementById("ringProgress");
    const scoreValue = document.getElementById("scoreValue");
    const verdictBadge = document.getElementById("verdictBadge");
    const riskMeta = document.getElementById("riskMeta");
    const verdictTitle = document.getElementById("verdictTitle");
    const verdictSummary = document.getElementById("verdictSummary");
    const copyReportBtn = document.getElementById("copyReportBtn");
    const copyReportLabel = document.getElementById("copyReportLabel");

    const anatomyStrip = document.getElementById("anatomyStrip");
    const anatomyGrid = document.getElementById("anatomyGrid");
    const checksList = document.getElementById("checksList");
    const adviceList = document.getElementById("adviceList");
    const filterPills = Array.from(document.querySelectorAll(".filter-pill"));

    const bulkInput = document.getElementById("bulkInput");
    const loadSampleBulkBtn = document.getElementById("loadSampleBulkBtn");
    const clearBulkBtn = document.getElementById("clearBulkBtn");
    const scanBulkBtn = document.getElementById("scanBulkBtn");
    const bulkError = document.getElementById("bulkError");
    const bulkResultsWrap = document.getElementById("bulkResultsWrap");
    const bulkTableBody = document.getElementById("bulkTableBody");
    const bulkFilterBtns = Array.from(document.querySelectorAll(".bulk-filter"));
    const exportCsvBtn = document.getElementById("exportCsvBtn");
    const exportJsonBtn = document.getElementById("exportJsonBtn");

    const kpiTotal = document.getElementById("kpiTotal");
    const kpiHigh = document.getElementById("kpiHigh");
    const kpiMedium = document.getElementById("kpiMedium");
    const kpiLow = document.getElementById("kpiLow");

    const historyEmpty = document.getElementById("historyEmpty");
    const historyList = document.getElementById("historyList");
    const clearHistoryBtn = document.getElementById("clearHistoryBtn");

    function escapeHtml(str) {
        return String(str)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function scoreColor(level) {
        if (level === "high") return "#dc2626";
        if (level === "medium") return "#f59e0b";
        return "#10b981";
    }

    function switchTab(target) {
        Object.keys(tabBtns).forEach((key) => {
            const active = key === target;
            tabBtns[key].classList.toggle("active", active);
            tabBtns[key].setAttribute("aria-selected", active ? "true" : "false");
            panels[key].hidden = !active;
            panels[key].classList.toggle("active", active);
        });
        if (target === "history") {
            renderHistory();
        }
    }

    // History storage helpers
    function loadHistory() {
        try {
            const raw = localStorage.getItem(HISTORY_KEY);
            const parsed = raw ? JSON.parse(raw) : [];
            return Array.isArray(parsed) ? parsed : [];
        } catch (_err) {
            return [];
        }
    }

    function saveHistory(items) {
        try {
            localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY)));
        } catch (_err) {
            // ignore storage quota errors
        }
        updateHistoryBadge(items.length);
    }

    function pushHistory(result) {
        const items = loadHistory().filter((entry) => entry.raw !== result.raw);
        items.unshift({
            raw: result.raw,
            registrable: result.anatomy.registrable || result.anatomy.hostname || result.anatomy.protocol,
            score: result.score,
            level: result.verdict.level,
            shortLabel: result.verdict.shortLabel,
            flags: result.stats.flags,
            analyzedAt: result.analyzedAt
        });
        saveHistory(items);
    }

    function updateHistoryBadge(count) {
        if (count > 0) {
            historyBadge.textContent = String(count);
            historyBadge.hidden = false;
        } else {
            historyBadge.hidden = true;
        }
    }

    function formatRelativeTime(iso) {
        try {
            const date = new Date(iso);
            return date.toLocaleString(undefined, {
                month: "short",
                day: "numeric",
                hour: "2-digit",
                minute: "2-digit"
            });
        } catch (_err) {
            return "";
        }
    }

    function renderSamples() {
        sampleChips.innerHTML = Detector.SAMPLE_URLS.map(
            (item, idx) =>
                `<button type="button" class="sample-chip" data-idx="${idx}" title="${escapeHtml(item.url)}">` +
                `<span class="chip-dot ${escapeHtml(item.category)}" aria-hidden="true"></span>` +
                `${escapeHtml(item.label)}</button>`
        ).join("");

        sampleChips.addEventListener("click", (e) => {
            const btn = e.target.closest(".sample-chip");
            if (!btn) return;
            const sample = Detector.SAMPLE_URLS[Number(btn.dataset.idx)];
            if (!sample) return;
            urlInput.value = sample.url;
            clearBtn.hidden = false;
            runAnalysis(sample.url);
        });
    }

    function renderAnatomy(anatomy) {
        const parts = [];
        if (anatomy.protocol) {
            const insecure = anatomy.protocol === "http:" || ["javascript:", "data:", "vbscript:", "file:"].includes(anatomy.protocol);
            parts.push(`<span class="tok tok-proto${insecure ? " insecure" : ""}" title="Protocol">${escapeHtml(anatomy.protocol + (anatomy.hostname ? "//" : ""))}</span>`);
        }
        if (anatomy.userinfo) {
            parts.push(`<span class="tok tok-userinfo" title="Userinfo prefix (ignored by browsers)">${escapeHtml(anatomy.userinfo)}</span>`);
        }
        if (anatomy.subdomain) {
            parts.push(`<span class="tok tok-sub" title="Subdomain">${escapeHtml(anatomy.subdomain + ".")}</span>`);
        }
        if (anatomy.registrable) {
            parts.push(`<span class="tok tok-domain" title="True Registrable Domain">${escapeHtml(anatomy.registrable)}</span>`);
        } else if (anatomy.hostname) {
            parts.push(`<span class="tok tok-domain" title="Host">${escapeHtml(anatomy.hostname)}</span>`);
        }
        if (anatomy.port) {
            parts.push(`<span class="tok tok-port" title="Port">:${escapeHtml(anatomy.port)}</span>`);
        }
        if (anatomy.path) {
            parts.push(`<span class="tok tok-path" title="Path">${escapeHtml(anatomy.path)}</span>`);
        }
        if (anatomy.query) {
            parts.push(`<span class="tok tok-query" title="Query string">${escapeHtml(anatomy.query)}</span>`);
        }
        if (anatomy.hash) {
            parts.push(`<span class="tok tok-query" title="Fragment">${escapeHtml(anatomy.hash)}</span>`);
        }
        anatomyStrip.innerHTML = parts.join("");

        const fields = [
            { label: "Protocol", value: anatomy.protocol || "—" },
            { label: "Subdomain", value: anatomy.subdomain || "None" },
            { label: "True Domain", value: anatomy.registrable || anatomy.hostname || "—", highlight: true },
            { label: "TLD", value: anatomy.tld ? `.${anatomy.tld}` : "—" },
            { label: "Port", value: anatomy.port || (anatomy.protocol === "https:" ? "443 (default)" : anatomy.protocol === "http:" ? "80 (default)" : "—") },
            { label: "Path", value: anatomy.path || "/" }
        ];
        if (anatomy.userinfo) {
            fields.splice(1, 0, { label: "Userinfo (@)", value: anatomy.userinfo });
        }

        anatomyGrid.innerHTML = fields
            .map(
                (f) =>
                    `<div class="anatomy-cell${f.highlight ? " highlight" : ""}">` +
                    `<dt>${escapeHtml(f.label)}</dt><dd>${escapeHtml(f.value)}</dd></div>`
            )
            .join("");
    }

    function checkIconSvg(type) {
        if (type === "pass") {
            return `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>`;
        }
        return `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 9v4M12 17h.01"/><path d="m10.3 3.9-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3l-8-14a2 2 0 0 0-3.4 0Z"/></svg>`;
    }

    function renderChecks(result) {
        const filtered = result.checks.filter((c) => {
            if (currentCheckFilter === "all") return true;
            return c.status === currentCheckFilter;
        });

        if (filtered.length === 0) {
            checksList.innerHTML = `<li class="history-empty">No ${currentCheckFilter === "flag" ? "risk flags" : "passed checks"} for this URL.</li>`;
            return;
        }

        checksList.innerHTML = filtered
            .map((c) => {
                const iconClass = c.status === "pass" ? "pass" : c.severity;
                const badgeText = c.status === "pass" ? "Pass" : `${c.severity} +${c.weight}`;
                const evidenceHtml = c.evidence
                    ? `<code class="check-evidence">${escapeHtml(c.evidence)}</code>`
                    : "";
                return (
                    `<li class="check-item">` +
                    `<span class="check-icon ${escapeHtml(iconClass)}" aria-hidden="true">${checkIconSvg(c.status)}</span>` +
                    `<div class="check-content">` +
                    `<div class="check-title-row">` +
                    `<span class="check-title">${escapeHtml(c.title)}</span>` +
                    `<span class="sev-tag ${escapeHtml(iconClass)}">${escapeHtml(badgeText)}</span>` +
                    `</div>` +
                    `<p class="check-desc">${escapeHtml(c.description)}</p>` +
                    evidenceHtml +
                    `</div></li>`
                );
            })
            .join("");
    }

    function renderResult(result) {
        currentResult = result;
        emptyState.hidden = true;
        resultContainer.hidden = false;

        const level = result.verdict.level;
        const offset = RING_CIRCUMFERENCE * (1 - result.score / 100);
        ringProgress.style.stroke = scoreColor(level);
        ringProgress.style.strokeDashoffset = String(offset);
        scoreValue.textContent = String(result.score);

        verdictBadge.className = `verdict-badge ${level}`;
        verdictBadge.textContent = result.verdict.shortLabel;
        riskMeta.textContent = `${result.stats.flags} risk ${result.stats.flags === 1 ? "flag" : "flags"} · ${result.stats.passed} passed`;
        verdictTitle.textContent = result.verdict.label;
        verdictSummary.textContent = result.verdict.summary;

        renderAnatomy(result.anatomy);
        renderChecks(result);
        adviceList.innerHTML = result.verdict.advice
            .map((line) => `<li>${escapeHtml(line)}</li>`)
            .join("");
    }

    function runAnalysis(raw, recordHistory = true) {
        formError.hidden = true;
        const result = Detector.analyzeURL(raw);
        if (!result.valid) {
            formError.textContent = result.error;
            formError.hidden = false;
            return;
        }
        renderResult(result);
        if (recordHistory) {
            pushHistory(result);
        }
    }

    // Bulk scanner
    function renderBulkTable() {
        const filtered = bulkResults.filter((r) => {
            if (currentBulkFilter === "all") return true;
            return r.valid && r.verdict.level === currentBulkFilter;
        });

        if (filtered.length === 0) {
            bulkTableBody.innerHTML = `<tr><td colspan="6" class="history-empty">No URLs match this filter.</td></tr>`;
            return;
        }

        bulkTableBody.innerHTML = filtered
            .map((r) => {
                if (!r.valid) {
                    return (
                        `<tr>` +
                        `<td class="cell-url" title="${escapeHtml(r.raw)}">${escapeHtml(r.raw)}</td>` +
                        `<td colspan="4" style="color:var(--danger);font-size:0.82rem;">${escapeHtml(r.error)}</td>` +
                        `<td></td></tr>`
                    );
                }
                const origIdx = bulkResults.indexOf(r);
                const level = r.verdict.level;
                const domain = r.anatomy.registrable || r.anatomy.hostname || r.anatomy.protocol;
                return (
                    `<tr>` +
                    `<td class="cell-url" title="${escapeHtml(r.raw)}">${escapeHtml(r.raw)}</td>` +
                    `<td class="cell-domain">${escapeHtml(domain)}</td>` +
                    `<td><div class="score-bar-wrap">` +
                    `<div class="score-bar"><div class="score-bar-fill ${level}" style="width:${r.score}%"></div></div>` +
                    `<span class="score-text">${r.score}</span></div></td>` +
                    `<td><span class="verdict-badge ${level}">${escapeHtml(r.verdict.shortLabel)}</span></td>` +
                    `<td style="font-family:var(--font-mono);font-size:0.82rem;">${r.stats.flags}</td>` +
                    `<td><button type="button" class="secondary-btn inspect-bulk-btn" data-idx="${origIdx}">Inspect</button></td>` +
                    `</tr>`
                );
            })
            .join("");
    }

    function runBulkScan() {
        bulkError.hidden = true;
        const lines = bulkInput.value.split(/\r?\n/);
        const results = Detector.analyzeBatch(lines);
        if (results.length === 0) {
            bulkError.textContent = "Enter at least one URL (one per line) to scan.";
            bulkError.hidden = false;
            return;
        }

        bulkResults = results;
        const valid = results.filter((r) => r.valid);
        kpiTotal.textContent = String(results.length);
        kpiHigh.textContent = String(valid.filter((r) => r.verdict.level === "high").length);
        kpiMedium.textContent = String(valid.filter((r) => r.verdict.level === "medium").length);
        kpiLow.textContent = String(valid.filter((r) => r.verdict.level === "low").length);

        bulkResultsWrap.hidden = false;
        renderBulkTable();
    }

    function downloadFile(filename, content, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    }

    function exportCsv() {
        if (bulkResults.length === 0) return;
        const csvCell = (val) => `"${String(val ?? "").replace(/"/g, '""')}"`;
        const header = ["url", "valid", "domain", "score", "verdict", "flags", "passed", "flagged_checks"].join(",");
        const rows = bulkResults.map((r) => {
            if (!r.valid) {
                return [csvCell(r.raw), "false", "", "", csvCell(r.error), 0, 0, ""].join(",");
            }
            const flaggedTitles = r.checks.filter((c) => c.status === "flag").map((c) => c.title).join("; ");
            return [
                csvCell(r.raw),
                "true",
                csvCell(r.anatomy.registrable || r.anatomy.hostname),
                r.score,
                csvCell(r.verdict.shortLabel),
                r.stats.flags,
                r.stats.passed,
                csvCell(flaggedTitles)
            ].join(",");
        });
        downloadFile("phishing-scan-results.csv", [header, ...rows].join("\n"), "text/csv;charset=utf-8");
    }

    function exportJson() {
        if (bulkResults.length === 0) return;
        downloadFile("phishing-scan-results.json", JSON.stringify(bulkResults, null, 2), "application/json;charset=utf-8");
    }

    // History view
    function renderHistory() {
        const items = loadHistory();
        updateHistoryBadge(items.length);
        if (items.length === 0) {
            historyEmpty.hidden = false;
            historyList.hidden = true;
            return;
        }
        historyEmpty.hidden = true;
        historyList.hidden = false;
        historyList.innerHTML = items
            .map(
                (item, idx) =>
                    `<li class="history-item">` +
                    `<div class="history-main" data-idx="${idx}" title="Click to re-analyze">` +
                    `<div class="history-url">${escapeHtml(item.raw)}</div>` +
                    `<div class="history-meta">Domain: ${escapeHtml(item.registrable || "—")} &middot; ${item.flags} flags &middot; ${escapeHtml(formatRelativeTime(item.analyzedAt))}</div>` +
                    `</div>` +
                    `<div class="history-right">` +
                    `<span class="verdict-badge ${escapeHtml(item.level)}">${escapeHtml(item.shortLabel)} (${item.score})</span>` +
                    `<button type="button" class="ghost-btn remove-history-btn" data-idx="${idx}">Remove</button>` +
                    `</div></li>`
            )
            .join("");
    }

    // Event wiring
    Object.keys(tabBtns).forEach((key) => {
        tabBtns[key].addEventListener("click", () => switchTab(key));
    });

    urlInput.addEventListener("input", () => {
        clearBtn.hidden = urlInput.value.length === 0;
        if (!formError.hidden) formError.hidden = true;
    });

    clearBtn.addEventListener("click", () => {
        urlInput.value = "";
        clearBtn.hidden = true;
        formError.hidden = true;
        urlInput.focus();
    });

    pasteBtn.addEventListener("click", async () => {
        try {
            const text = await navigator.clipboard.readText();
            if (text) {
                urlInput.value = text.trim();
                clearBtn.hidden = false;
                runAnalysis(urlInput.value);
            }
        } catch (_err) {
            formError.textContent = "Clipboard access was denied. Paste the URL directly into the input box.";
            formError.hidden = false;
            urlInput.focus();
        }
    });

    urlForm.addEventListener("submit", (e) => {
        e.preventDefault();
        runAnalysis(urlInput.value);
    });

    filterPills.forEach((pill) => {
        pill.addEventListener("click", () => {
            currentCheckFilter = pill.dataset.filter;
            filterPills.forEach((p) => p.classList.toggle("active", p === pill));
            if (currentResult) renderChecks(currentResult);
        });
    });

    copyReportBtn.addEventListener("click", async () => {
        if (!currentResult) return;
        const text = Detector.formatTextReport(currentResult);
        try {
            await navigator.clipboard.writeText(text);
            copyReportLabel.textContent = "Copied!";
            setTimeout(() => {
                copyReportLabel.textContent = "Copy Report";
            }, 1800);
        } catch (_err) {
            copyReportLabel.textContent = "Copy failed";
            setTimeout(() => {
                copyReportLabel.textContent = "Copy Report";
            }, 1800);
        }
    });

    loadSampleBulkBtn.addEventListener("click", () => {
        bulkInput.value = Detector.SAMPLE_URLS.map((s) => s.url).join("\n");
        bulkError.hidden = true;
    });

    clearBulkBtn.addEventListener("click", () => {
        bulkInput.value = "";
        bulkResults = [];
        bulkResultsWrap.hidden = true;
        bulkError.hidden = true;
    });

    scanBulkBtn.addEventListener("click", runBulkScan);

    bulkFilterBtns.forEach((btn) => {
        btn.addEventListener("click", () => {
            currentBulkFilter = btn.dataset.level;
            bulkFilterBtns.forEach((b) => b.classList.toggle("active", b === btn));
            renderBulkTable();
        });
    });

    bulkTableBody.addEventListener("click", (e) => {
        const btn = e.target.closest(".inspect-bulk-btn");
        if (!btn) return;
        const item = bulkResults[Number(btn.dataset.idx)];
        if (!item || !item.valid) return;
        urlInput.value = item.raw;
        clearBtn.hidden = false;
        switchTab("single");
        renderResult(item);
        pushHistory(item);
    });

    exportCsvBtn.addEventListener("click", exportCsv);
    exportJsonBtn.addEventListener("click", exportJson);

    historyList.addEventListener("click", (e) => {
        const removeBtn = e.target.closest(".remove-history-btn");
        if (removeBtn) {
            const idx = Number(removeBtn.dataset.idx);
            const items = loadHistory();
            items.splice(idx, 1);
            saveHistory(items);
            renderHistory();
            return;
        }
        const main = e.target.closest(".history-main");
        if (main) {
            const items = loadHistory();
            const item = items[Number(main.dataset.idx)];
            if (!item) return;
            urlInput.value = item.raw;
            clearBtn.hidden = false;
            switchTab("single");
            runAnalysis(item.raw, true);
        }
    });

    clearHistoryBtn.addEventListener("click", () => {
        saveHistory([]);
        renderHistory();
    });

    // Init
    renderSamples();
    updateHistoryBadge(loadHistory().length);
})();
