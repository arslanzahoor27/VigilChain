"use strict";

const elements = {
    sidebar: document.getElementById("sidebar"),
    menuToggle: document.getElementById("menu-toggle"),
    themeToggle: document.getElementById("theme-toggle"),
    themeIcon: document.getElementById("theme-icon"),
    settingsThemeToggle: document.getElementById("settings-theme-toggle"),
    scrollSpyToggle: document.getElementById("scroll-spy-toggle"),
    pollIntervalSelect: document.getElementById("poll-interval-select"),
    defaultWindowSelect: document.getElementById("default-window-select"),
    settingsExportPdf: document.getElementById("settings-export-pdf"),
    exportReportBtn: document.getElementById("export-report-btn"),
    navigationLinks: document.querySelectorAll(".nav-link"),
    pageTitle: document.getElementById("page-title"),
    protectionForm: document.getElementById("protection-form"),
    folderPath: document.getElementById("folder-path"),
    browseButton: document.getElementById("browse-button"),
    startButton: document.getElementById("start-button"),
    stopButton: document.getElementById("stop-button"),
    verifyButton: document.getElementById("verify-button"),
    severityFilter: document.getElementById("severity-filter"),
    refreshEvents: document.getElementById("refresh-events"),
    refreshArrow: document.getElementById("refresh-arrow"),
    controlMessage: document.getElementById("control-message"),
    statusIndicator: document.getElementById("status-indicator"),
    systemStatus: document.getElementById("system-status"),
    ribbonDaemon: document.getElementById("ribbon-daemon"),
    ribbonLedger: document.getElementById("ribbon-ledger"),
    baselineCount: document.getElementById("baseline-count"),
    monitoringValue: document.getElementById("monitoring-value"),
    integrityValue: document.getElementById("integrity-value"),
    eventCount: document.getElementById("event-count"),
    protectedFolder: document.getElementById("protected-folder"),
    verificationResult: document.getElementById("verification-result"),
    kernelStreamBody: document.getElementById("kernel-stream-body"),
    eventsTableBody: document.getElementById("events-table-body"),
    activityChart: document.getElementById("activity-chart"),
    severityChart: document.getElementById("severity-chart"),
    auditChain: document.getElementById("audit-chain"),
    aegisCanvas: document.getElementById("aegis-canvas"),
    aegisStage: document.getElementById("aegis-stage"),
    aegisStateText: document.getElementById("aegis-state-text"),
    aegisHashTicker: document.getElementById("aegis-hash-ticker"),
    ambientGlow: document.getElementById("ambient-glow"),
    heroStage: document.getElementById("hero-stage"),
    notifBellBtn: document.getElementById("notif-bell-btn"),
    notifBadge: document.getElementById("notif-badge"),
    notifPopover: document.getElementById("notif-popover"),
    notifPopoverList: document.getElementById("notif-popover-list"),
    notifViewAll: document.getElementById("notif-view-all"),
    detailModal: document.getElementById("detail-modal"),
    detailModalEyebrow: document.getElementById("detail-modal-eyebrow"),
    detailModalTitle: document.getElementById("detail-modal-title"),
    detailModalBody: document.getElementById("detail-modal-body"),
    detailModalClose: document.getElementById("detail-modal-close")
};

const state = {
    requestInProgress: false,
    monitoring: false,
    chainTampered: false,
    activeCriticalBreach: false,
    sessionStartedAtMs: null,
    lastKnownEventCount: null,
    baselineTotal: 0,
    protectedPath: "No folder selected",
    verificationState: "UNKNOWN",
    events: [],
    severityFilter: "ALL",
    activityMode: "7d",
    severityScope: "all",
    pollMs: 5000,
    scrollSpyEnabled: true,
    programmaticScrollUntil: 0,
    refreshInterval: null,
    theme: "dark",
    seenAlertIds: new Set()
};

const SEVERITIES = ["Low", "Medium", "High", "Critical"];

const SEVERITY_COLORS = {
    Low: "#10b981",
    Medium: "#f59e0b",
    High: "#ef4444",
    Critical: "#a855f7"
};

function isBreachActive() {
    return state.chainTampered || (state.monitoring && state.activeCriticalBreach);
}

function createElement(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = String(text);
    return element;
}

/* =========================================================
   ACCURATE TIMESTAMP PARSING (UTC DB -> LOCAL DEVICE TIME)
   ========================================================= */
function parseTimestampSafe(rawValue) {
    if (!rawValue) return null;
    if (rawValue instanceof Date) {
        return Number.isNaN(rawValue.getTime()) ? null : rawValue;
    }
    const str = String(rawValue).trim();
    if (!str) return null;

    const isoLike = str.replace(" ", "T");
    const hasTimezone = /([zZ]|[+-]\d{2}:?\d{2})$/.test(isoLike);

    if (hasTimezone) {
        const d = new Date(isoLike);
        return Number.isNaN(d.getTime()) ? null : d;
    }

    const match = isoLike.match(
        /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?$/
    );
    if (match) {
        const year = Number(match[1]);
        const month = Number(match[2]) - 1;
        const day = Number(match[3]);
        const hour = Number(match[4]);
        const minute = Number(match[5]);
        const second = Number(match[6] || "0");
        const utcMs = Date.UTC(year, month, day, hour, minute, second);
        const utcDate = new Date(utcMs);
        if (!Number.isNaN(utcDate.getTime())) {
            return utcDate;
        }
    }

    const fallback = new Date(isoLike + "Z");
    if (!Number.isNaN(fallback.getTime())) {
        return fallback;
    }

    const plain = new Date(isoLike);
    return Number.isNaN(plain.getTime()) ? null : plain;
}

function getEventDate(event) {
    return parseTimestampSafe(event?.created_at);
}

function formatTimestamp(timestamp) {
    const parsed = parseTimestampSafe(timestamp);
    return parsed ? parsed.toLocaleString() : (timestamp || "Unknown");
}

/* =========================================================
   SEVERITY CLASSIFICATION (LOW / MEDIUM / HIGH / CRITICAL)
   ========================================================= */
function normalizeEventsSeverity(rawEvents) {
    const list = Array.isArray(rawEvents) ? rawEvents : [];
    const modifiedFiles = new Set();

    for (const ev of list) {
        const action = String(ev.event_type || "").toLowerCase();
        if (action.includes("modif") || action.includes("edit") || action.includes("change")) {
            if (ev.file_path) modifiedFiles.add(String(ev.file_path));
        }
    }

    const multiFileModified = modifiedFiles.size >= 2;

    return list.map((ev) => {
        const action = String(ev.event_type || "").toLowerCase();
        const filePath = String(ev.file_path || "").toLowerCase();
        const rawSev = String(ev.severity || "").trim().toLowerCase();

        let computed = "Low";

        if (
            action.includes("delet") ||
            action.includes("remov") ||
            action.includes("unlink") ||
            filePath.includes("canary") ||
            filePath.includes("decoy") ||
            rawSev === "critical"
        ) {
            computed = "Critical";
        } else if (
            multiFileModified &&
            (action.includes("modif") || action.includes("edit") || action.includes("change"))
        ) {
            computed = "High";
        } else if (rawSev === "high") {
            computed = "High";
        } else if (
            action.includes("modif") ||
            action.includes("edit") ||
            action.includes("change") ||
            action.includes("renam") ||
            action.includes("mov")
        ) {
            computed = "Medium";
        } else if (rawSev === "medium") {
            computed = "Medium";
        } else {
            computed = "Low";
        }

        return {
            ...ev,
            severity: computed
        };
    });
}

/* =========================================================
   SMOOTH NUMERIC COUNTER ANIMATION
   ========================================================= */
function animateNumber(element, targetValue) {
    if (!element) return;
    const end = Number(targetValue) || 0;
    const start = Number(element.dataset.currentVal || 0);
    if (start === end) {
        element.textContent = String(end);
        return;
    }

    element.dataset.currentVal = String(end);
    const duration = 420;
    const startTime = performance.now();

    function step(now) {
        const progress = Math.min((now - startTime) / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = Math.round(start + (end - start) * eased);
        element.textContent = String(current);
        if (progress < 1) requestAnimationFrame(step);
    }

    requestAnimationFrame(step);
}

/* =========================================================
   3D KINETIC CYBER-AEGIS CORE ENGINE
   ========================================================= */
const aegisEngine = (() => {
    const canvas = elements.aegisCanvas;
    if (!canvas) return { pulse: () => {} };

    const ctx = canvas.getContext("2d");
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const size = 340;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    ctx.scale(dpr, dpr);

    const cx = size / 2;
    const cy = size / 2;

    let angle = 0;
    let radarAngle = 0;
    let pulseScale = 0;
    let targetTiltX = 0;
    let targetTiltY = 0;
    let currentTiltX = 0;
    let currentTiltY = 0;

    const hexParticles = Array.from({ length: 24 }, (_, i) => ({
        orbit: 78 + (i % 4) * 22,
        theta: (Math.PI * 2 * i) / 24,
        speed: (i % 2 === 0 ? 1 : -1) * (0.0045 + (i % 4) * 0.0016)
    }));

    if (elements.aegisStage) {
        elements.aegisStage.addEventListener("mousemove", (e) => {
            const rect = elements.aegisStage.getBoundingClientRect();
            const nx = (e.clientX - rect.left) / rect.width - 0.5;
            const ny = (e.clientY - rect.top) / rect.height - 0.5;
            targetTiltX = nx * 16;
            targetTiltY = ny * 16;
        });

        elements.aegisStage.addEventListener("mouseleave", () => {
            targetTiltX = 0;
            targetTiltY = 0;
        });

        elements.aegisStage.addEventListener("click", () => {
            pulseScale = 1;
        });
    }

    function getPalette() {
        if (isBreachActive()) {
            return {
                primary: "#ef4444",
                secondary: "#f59e0b",
                glow: "rgba(239, 68, 68, 0.3)",
                faint: "rgba(239, 68, 68, 0.14)"
            };
        }
        if (state.monitoring) {
            return {
                primary: "#10b981",
                secondary: "#34d399",
                glow: "rgba(16, 185, 129, 0.36)",
                faint: "rgba(16, 185, 129, 0.18)"
            };
        }
        return {
            primary: "#10b981",
            secondary: "#34d399",
            glow: "rgba(16, 185, 129, 0.24)",
            faint: "rgba(16, 185, 129, 0.11)"
        };
    }

    function drawHexagon(x, y, radius, rotation) {
        ctx.beginPath();
        for (let i = 0; i < 6; i++) {
            const a = rotation + (Math.PI / 3) * i;
            const px = x + radius * Math.cos(a);
            const py = y + radius * Math.sin(a);
            if (i === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
        }
        ctx.closePath();
    }

    function render() {
        ctx.clearRect(0, 0, size, size);

        currentTiltX += (targetTiltX - currentTiltX) * 0.08;
        currentTiltY += (targetTiltY - currentTiltY) * 0.08;

        const breach = isBreachActive();
        const palette = getPalette();
        const speedMultiplier = breach ? 2.2 : state.monitoring ? 1.6 : 0.9;

        angle += 0.014 * speedMultiplier;
        radarAngle += 0.03 * speedMultiplier;
        if (pulseScale > 0.005) pulseScale *= 0.94;
        else pulseScale = 0;

        const ox = cx + currentTiltX * 0.5;
        const oy = cy + currentTiltY * 0.5;

        const aura = ctx.createRadialGradient(ox, oy, 10, ox, oy, 154);
        aura.addColorStop(0, palette.glow);
        aura.addColorStop(1, "rgba(0,0,0,0)");
        ctx.fillStyle = aura;
        ctx.beginPath();
        ctx.arc(ox, oy, 154, 0, Math.PI * 2);
        ctx.fill();

        const waveRadius = 60 + ((radarAngle * 28) % 82) + pulseScale * 18;
        const waveAlpha = Math.max(0, 0.38 * (1 - (waveRadius - 60) / 100));
        ctx.strokeStyle = palette.primary;
        ctx.globalAlpha = waveAlpha;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(ox, oy, waveRadius, 0, Math.PI * 2);
        ctx.stroke();
        ctx.globalAlpha = 1;

        ctx.save();
        ctx.translate(ox, oy);
        ctx.rotate(radarAngle);
        const sweepGrad = ctx.createLinearGradient(0, 0, 140, 0);
        sweepGrad.addColorStop(0, palette.glow);
        sweepGrad.addColorStop(1, "rgba(0,0,0,0)");
        ctx.fillStyle = sweepGrad;
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.arc(0, 0, 140, -0.38, 0.38);
        ctx.closePath();
        ctx.fill();
        ctx.restore();

        ctx.save();
        ctx.translate(ox, oy);
        ctx.rotate(angle * 0.48);
        ctx.strokeStyle = palette.faint;
        ctx.lineWidth = 1.2;
        ctx.setLineDash([4, 8]);
        ctx.beginPath();
        ctx.arc(0, 0, 144, 0, Math.PI * 2);
        ctx.stroke();
        ctx.setLineDash([]);

        for (let i = 0; i < 16; i++) {
            const tickAngle = (Math.PI * 2 * i) / 16;
            const r1 = i % 4 === 0 ? 133 : 139;
            const r2 = 146;
            ctx.strokeStyle = i % 4 === 0 ? palette.primary : palette.faint;
            ctx.lineWidth = i % 4 === 0 ? 2 : 1;
            ctx.beginPath();
            ctx.moveTo(Math.cos(tickAngle) * r1, Math.sin(tickAngle) * r1);
            ctx.lineTo(Math.cos(tickAngle) * r2, Math.sin(tickAngle) * r2);
            ctx.stroke();
        }
        ctx.restore();

        ctx.save();
        ctx.translate(ox - currentTiltX * 0.25, oy - currentTiltY * 0.25);
        ctx.rotate(-angle * 0.92);
        ctx.strokeStyle = palette.primary;
        ctx.lineWidth = 2.3;
        ctx.beginPath();
        ctx.arc(0, 0, 114, 0.2, 1.9);
        ctx.stroke();

        ctx.strokeStyle = palette.secondary;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(0, 0, 114, Math.PI + 0.3, Math.PI + 1.8);
        ctx.stroke();
        ctx.restore();

        for (const p of hexParticles) {
            p.theta += p.speed * speedMultiplier;
            const px = ox + Math.cos(p.theta) * p.orbit;
            const py = oy + Math.sin(p.theta) * p.orbit * 0.88;

            ctx.fillStyle = palette.primary;
            ctx.beginPath();
            ctx.arc(px, py, 2.3, 0, Math.PI * 2);
            ctx.fill();
        }

        const breathe = Math.sin(angle * 2.6) * 3 + pulseScale * 14;
        const coreX = ox + currentTiltX * 0.6;
        const coreY = oy + currentTiltY * 0.6;

        ctx.strokeStyle = palette.primary;
        ctx.lineWidth = 2;
        drawHexagon(coreX, coreY, 54 + breathe * 0.4, angle * 0.3);
        ctx.stroke();

        ctx.strokeStyle = palette.secondary;
        ctx.lineWidth = 1.2;
        drawHexagon(coreX, coreY, 40 - breathe * 0.2, -angle * 0.5);
        ctx.stroke();

        ctx.fillStyle = palette.faint;
        drawHexagon(coreX, coreY, 34, 0);
        ctx.fill();

        ctx.strokeStyle = palette.primary;
        ctx.lineWidth = 2.4;
        ctx.beginPath();
        ctx.moveTo(coreX, coreY - 15);
        ctx.lineTo(coreX + 13, coreY - 9);
        ctx.lineTo(coreX + 13, coreY + 2);
        ctx.quadraticCurveTo(coreX + 13, coreY + 13, coreX, coreY + 18);
        ctx.quadraticCurveTo(coreX - 13, coreY + 13, coreX - 13, coreY + 2);
        ctx.lineTo(coreX - 13, coreY - 9);
        ctx.closePath();
        ctx.stroke();

        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 2.2;
        ctx.beginPath();
        if (breach) {
            ctx.moveTo(coreX, coreY - 6);
            ctx.lineTo(coreX, coreY + 3);
            ctx.moveTo(coreX, coreY + 8);
            ctx.lineTo(coreX, coreY + 9);
        } else {
            ctx.moveTo(coreX - 5, coreY + 1);
            ctx.lineTo(coreX - 1, coreY + 5);
            ctx.lineTo(coreX + 6, coreY - 4);
        }
        ctx.stroke();

        requestAnimationFrame(render);
    }

    requestAnimationFrame(render);

    return {
        pulse: () => { pulseScale = 1; }
    };
})();

function syncAegisTelemetry() {
    const breach = isBreachActive();
    document.body.classList.toggle("state-breach", breach);

    if (elements.ribbonDaemon) {
        elements.ribbonDaemon.textContent = state.monitoring ? "ACTIVE" : "OFF";
    }

    if (elements.ribbonLedger) {
        elements.ribbonLedger.textContent = state.verificationState;
    }

    if (!elements.aegisStateText || !elements.aegisHashTicker) return;

    if (breach) {
        elements.aegisStateText.textContent = "ALERT · TAMPER OR CRITICAL EVENT";
    } else if (state.monitoring) {
        elements.aegisStateText.textContent = "ACTIVE · WATCHING FOLDER";
    } else {
        elements.aegisStateText.textContent = "STANDBY · MONITORING OFF";
    }

    if (state.events.length > 0 && state.events[0].current_hash) {
        const h = state.events[0].current_hash;
        elements.aegisHashTicker.textContent = `LATEST HASH: ${h.slice(0, 10)}...${h.slice(-8)}`;
    } else if (state.monitoring) {
        elements.aegisHashTicker.textContent = "BASELINE & CANARY READY";
    } else {
        elements.aegisHashTicker.textContent = "NO ACTIVE FOLDER";
    }
}

function initializeMouseMotion() {
    window.addEventListener("mousemove", (e) => {
        if (!elements.ambientGlow) return;
        const nx = (e.clientX / window.innerWidth - 0.5) * 48;
        const ny = (e.clientY / window.innerHeight - 0.5) * 48;
        elements.ambientGlow.style.transform = `translate3d(${nx}px, ${ny}px, 0)`;
    }, { passive: true });
}

/* =========================================================
   NOTIFICATIONS BELL (AUTO-CLEAR UNREAD ON VIEW)
   ========================================================= */
function loadSeenAlerts() {
    try {
        const raw = localStorage.getItem("vigilchain-seen-alerts");
        if (raw) {
            const arr = JSON.parse(raw);
            if (Array.isArray(arr)) state.seenAlertIds = new Set(arr.map(String));
        }
    } catch {
        // Ignore storage errors
    }
}

function saveSeenAlerts() {
    try {
        const arr = Array.from(state.seenAlertIds).slice(-250);
        localStorage.setItem("vigilchain-seen-alerts", JSON.stringify(arr));
    } catch {
        // Ignore storage errors
    }
}

function getHighCriticalAlerts(events) {
    return (Array.isArray(events) ? events : []).filter((e) => {
        const s = String(e.severity || "").toLowerCase();
        return s === "high" || s === "critical";
    });
}

function markAlertsAsSeen(alerts) {
    let changed = false;
    for (const ev of alerts) {
        const key = String(ev.id);
        if (!state.seenAlertIds.has(key)) {
            state.seenAlertIds.add(key);
            changed = true;
        }
    }
    if (changed) saveSeenAlerts();
    if (elements.notifBadge) {
        elements.notifBadge.textContent = "0";
        elements.notifBadge.classList.add("clean");
    }
}

function renderNotifications(events) {
    if (!elements.notifBadge || !elements.notifPopoverList) return;
    const alerts = getHighCriticalAlerts(events);
    const isPopoverOpen = elements.notifPopover && elements.notifPopover.classList.contains("open");

    if (isPopoverOpen) {
        markAlertsAsSeen(alerts);
    } else {
        const unseenCount = alerts.filter((ev) => !state.seenAlertIds.has(String(ev.id))).length;
        elements.notifBadge.textContent = String(unseenCount);
        elements.notifBadge.classList.toggle("clean", unseenCount === 0);
    }

    elements.notifPopoverList.replaceChildren();

    if (alerts.length === 0) {
        elements.notifPopoverList.appendChild(
            createElement("div", "notif-empty", "No high or critical alerts right now.")
        );
        return;
    }

    for (const ev of alerts.slice(0, 6)) {
        const item = createElement("div", "notif-item");
        item.append(
            createElement(
                "strong",
                "",
                `${String(ev.severity || "Alert").toUpperCase()} · ${String(ev.event_type || "").toUpperCase()} (#${ev.id})`
            ),
            createElement(
                "span",
                "",
                `${ev.file_path || "Unknown file"} · ${formatTimestamp(ev.created_at)}`
            )
        );
        item.addEventListener("click", () => {
            if (elements.notifPopover) elements.notifPopover.classList.remove("open");
            openEventDetailModal(ev);
        });
        elements.notifPopoverList.appendChild(item);
    }
}

/* =========================================================
   DEEP FORENSIC DETAIL INSPECTOR
   ========================================================= */
function appendKvRow(container, label, value) {
    const row = createElement("div", "detail-kv-row");
    row.append(createElement("span", "", label), createElement("strong", "", value));
    container.appendChild(row);
}

function openEventDetailModal(ev) {
    if (!elements.detailModal || !elements.detailModalBody || !ev) return;
    elements.detailModalBody.replaceChildren();

    if (elements.detailModalEyebrow) {
        elements.detailModalEyebrow.textContent = `FORENSIC EVENT RECORD #${ev.id}`;
    }
    if (elements.detailModalTitle) {
        elements.detailModalTitle.textContent = `${String(ev.event_type || "EVENT").toUpperCase()} · ${ev.severity || "Low"} Severity`;
    }

    appendKvRow(elements.detailModalBody, "Full File Path", ev.file_path || "Unknown");
    appendKvRow(elements.detailModalBody, "Recorded Timestamp", formatTimestamp(ev.created_at));
    appendKvRow(elements.detailModalBody, "Current Block SHA-256", ev.current_hash || "Not recorded");
    appendKvRow(elements.detailModalBody, "Linked Previous Hash", ev.previous_hash || "GENESIS_BLOCK");

    const rawBox = createElement("div", "detail-section-box");
    rawBox.appendChild(createElement("h4", "", "EVENT TELEMETRY METADATA"));
    const list = createElement("div", "detail-file-list");
    list.appendChild(
        createElement(
            "div",
            "detail-file-item",
            ev.event_data
                ? String(ev.event_data)
                : `Action '${ev.event_type}' classified as ${ev.severity} and recorded in SHA-256 chain.`
        )
    );
    rawBox.appendChild(list);
    elements.detailModalBody.appendChild(rawBox);

    elements.detailModal.classList.add("open");
    elements.detailModal.setAttribute("aria-hidden", "false");
}

function openDetailModal(kind) {
    if (!elements.detailModal || !elements.detailModalBody) return;
    elements.detailModalBody.replaceChildren();

    if (kind === "baseline") {
        if (elements.detailModalEyebrow) elements.detailModalEyebrow.textContent = "BASELINE & FILE FINGERPRINTS";
        if (elements.detailModalTitle) elements.detailModalTitle.textContent = "Folder & Baseline Deep Specs";

        appendKvRow(elements.detailModalBody, "Target Directory", state.protectedPath);
        appendKvRow(elements.detailModalBody, "Locked File Fingerprints", `${state.baselineTotal} file(s)`);
        appendKvRow(elements.detailModalBody, "Digest Algorithm", "SHA-256 (256-bit cryptographic hash)");
        appendKvRow(elements.detailModalBody, "Decoy Trap Layer", "Canary files active inside protected root");

        const recentPaths = Array.from(new Set(state.events.map((e) => e.file_path).filter(Boolean))).slice(0, 6);
        const box = createElement("div", "detail-section-box");
        box.appendChild(createElement("h4", "", "RECENTLY TOUCHED TARGETS IN DIRECTORY"));
        const list = createElement("div", "detail-file-list");
        if (recentPaths.length === 0) {
            list.appendChild(createElement("div", "detail-file-item", "No file mutations recorded in this folder yet."));
        } else {
            for (const p of recentPaths) {
                list.appendChild(createElement("div", "detail-file-item", p));
            }
        }
        box.appendChild(list);
        elements.detailModalBody.appendChild(box);
    } else if (kind === "monitor") {
        if (elements.detailModalEyebrow) elements.detailModalEyebrow.textContent = "WATCHDOG ENGINE INTERNALS";
        if (elements.detailModalTitle) elements.detailModalTitle.textContent = "Live Watcher & Action Breakdown";

        const createdCount = state.events.filter((e) => String(e.event_type).toLowerCase().includes("creat")).length;
        const modifiedCount = state.events.filter((e) => String(e.event_type).toLowerCase().includes("modif")).length;
        const deletedCount = state.events.filter((e) => String(e.event_type).toLowerCase().includes("delet")).length;

        appendKvRow(elements.detailModalBody, "Observer Thread", state.monitoring ? "RUNNING (Real-time OS hooks)" : "STOPPED");
        appendKvRow(elements.detailModalBody, "Created Events", String(createdCount));
        appendKvRow(elements.detailModalBody, "Modified Events", String(modifiedCount));
        appendKvRow(elements.detailModalBody, "Deleted Events", String(deletedCount));
        appendKvRow(elements.detailModalBody, "UI Sync Interval", `Every ${state.pollMs / 1000} seconds`);
    } else if (kind === "chain") {
        if (elements.detailModalEyebrow) elements.detailModalEyebrow.textContent = "CRYPTOGRAPHIC LEDGER PROOF";
        if (elements.detailModalTitle) elements.detailModalTitle.textContent = "Hash-Chain Verification Internals";

        const latest = state.events[0];
        const oldest = state.events[state.events.length - 1];

        appendKvRow(elements.detailModalBody, "Chain Integrity Verdict", state.verificationState);
        appendKvRow(elements.detailModalBody, "Total Sealed Blocks", `${state.events.length} block(s)`);
        appendKvRow(elements.detailModalBody, "Genesis Block ID", oldest ? `#${oldest.id}` : "None");
        appendKvRow(elements.detailModalBody, "Head Block ID", latest ? `#${latest.id}` : "None");
        appendKvRow(elements.detailModalBody, "Head SHA-256 Digest", latest?.current_hash || "N/A");
        appendKvRow(elements.detailModalBody, "Head Previous Link", latest?.previous_hash || "N/A");
    } else if (kind === "activity") {
        if (elements.detailModalEyebrow) elements.detailModalEyebrow.textContent = "TEMPORAL TELEMETRY";
        if (elements.detailModalTitle) elements.detailModalTitle.textContent = "Activity Window Breakdown";

        const now = Date.now();
        const last1h = state.events.filter((e) => {
            const d = getEventDate(e);
            return d && now - d.getTime() <= 3600 * 1000;
        }).length;
        const last12h = state.events.filter((e) => {
            const d = getEventDate(e);
            return d && now - d.getTime() <= 12 * 3600 * 1000;
        }).length;
        const last7d = state.events.filter((e) => {
            const d = getEventDate(e);
            return d && now - d.getTime() <= 7 * 86400 * 1000;
        }).length;

        appendKvRow(elements.detailModalBody, "Events in Last 1 Hour", `${last1h} event(s)`);
        appendKvRow(elements.detailModalBody, "Events in Last 12 Hours", `${last12h} event(s)`);
        appendKvRow(elements.detailModalBody, "Events in Last 7 Days", `${last7d} event(s)`);
        appendKvRow(elements.detailModalBody, "Latest Activity Timestamp", state.events[0] ? formatTimestamp(state.events[0].created_at) : "No events yet");
    } else if (kind === "severity") {
        if (elements.detailModalEyebrow) elements.detailModalEyebrow.textContent = "THREAT CLASSIFICATION RULES";
        if (elements.detailModalTitle) elements.detailModalTitle.textContent = "How Low / Medium / High / Critical Work";

        for (const sev of SEVERITIES) {
            const c = state.events.filter(
                (e) => String(e.severity || "").toLowerCase() === sev.toLowerCase()
            ).length;
            appendKvRow(elements.detailModalBody, `${sev} Severity Count`, `${c} event(s)`);
        }

        const box = createElement("div", "detail-section-box");
        box.appendChild(createElement("h4", "", "SEVERITY RULES"));
        const list = createElement("div", "detail-file-list");
        list.append(
            createElement("div", "detail-file-item", "Low: Non-destructive actions such as normal file creation."),
            createElement("div", "detail-file-item", "Medium: Moderate changes such as single file modification or rename."),
            createElement("div", "detail-file-item", "High: Heavy activity such as 2+ files modified or burst changes."),
            createElement("div", "detail-file-item", "Critical: Any file deletion or canary decoy trap triggered.")
        );
        box.appendChild(list);
        elements.detailModalBody.appendChild(box);
    }

    elements.detailModal.classList.add("open");
    elements.detailModal.setAttribute("aria-hidden", "false");
}

function closeDetailModal() {
    if (!elements.detailModal) return;
    elements.detailModal.classList.remove("open");
    elements.detailModal.setAttribute("aria-hidden", "true");
}

function initializeEnhancements() {
    loadSeenAlerts();

    if (elements.notifBellBtn && elements.notifPopover) {
        elements.notifBellBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            const willOpen = !elements.notifPopover.classList.contains("open");
            elements.notifPopover.classList.toggle("open", willOpen);
            if (willOpen) {
                markAlertsAsSeen(getHighCriticalAlerts(state.events));
            }
        });

        document.addEventListener("click", (e) => {
            if (!elements.notifPopover.contains(e.target) && e.target !== elements.notifBellBtn) {
                elements.notifPopover.classList.remove("open");
            }
        });
    }

    if (elements.notifViewAll) {
        elements.notifViewAll.addEventListener("click", () => {
            if (elements.notifPopover) elements.notifPopover.classList.remove("open");
            navigateTo("alerts");
        });
    }

    document.querySelectorAll("[data-jump-section]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const target = btn.dataset.jumpSection;
            if (target) navigateTo(target);
        });
    });

    document.querySelectorAll("[data-detail-kind]").forEach((btn) => {
        btn.addEventListener("click", () => {
            openDetailModal(btn.dataset.detailKind);
        });
    });

    if (elements.detailModalClose) {
        elements.detailModalClose.addEventListener("click", closeDetailModal);
    }
    if (elements.detailModal) {
        elements.detailModal.addEventListener("click", (e) => {
            if (e.target === elements.detailModal) closeDetailModal();
        });
    }
}

/* =========================================================
   API & DASHBOARD STATE LOGIC
   ========================================================= */
async function apiRequest(url, options = {}) {
    const response = await fetch(url, {
        ...options,
        headers: {
            "Content-Type": "application/json",
            ...options.headers
        }
    });

    let data;
    try {
        data = await response.json();
    } catch {
        throw new Error("The server returned an invalid response.");
    }

    if (!response.ok) {
        const error = new Error(data.message || "The requested operation failed.");
        error.data = data;
        error.status = response.status;
        throw error;
    }

    return data;
}

function showMessage(message, type = "") {
    elements.controlMessage.textContent = message;
    elements.controlMessage.className = "feedback-message";
    if (type) elements.controlMessage.classList.add(type);
}

function setButtonLoading(button, loading, originalText) {
    button.disabled = loading;
    button.textContent = loading ? "Please wait..." : originalText;
}

function updateMonitoringStatus(running) {
    const wasRunning = state.monitoring;
    state.monitoring = running === true;

    if (!state.monitoring) {
        state.activeCriticalBreach = false;
        state.sessionStartedAtMs = null;
    } else if (!wasRunning && !state.sessionStartedAtMs) {
        state.sessionStartedAtMs = Date.now();
    }

    elements.systemStatus.textContent = state.monitoring
        ? "Monitoring Active"
        : "Not Monitoring";

    elements.monitoringValue.textContent = state.monitoring ? "ACTIVE" : "OFF";
    elements.statusIndicator.classList.toggle("active", state.monitoring);

    elements.startButton.disabled = state.monitoring;
    elements.stopButton.disabled = !state.monitoring;
    elements.folderPath.disabled = state.monitoring;
    elements.browseButton.disabled = state.monitoring;

    syncAegisTelemetry();
}

function updateVerification(result) {
    if (!result || typeof result !== "object") return;

    const valid = result.valid === true;
    const isEmpty = String(result.status || "").toUpperCase() === "EMPTY";
    state.chainTampered = !valid && !isEmpty;
    state.verificationState = valid ? "VERIFIED" : isEmpty ? "EMPTY" : (result.status || "ALERT");

    elements.integrityValue.textContent = state.verificationState;

    elements.verificationResult.className = "verification-result";
    elements.verificationResult.classList.add(valid || isEmpty ? "valid" : "tampered");

    const symbol = createElement("div", "verification-symbol", valid || isEmpty ? "✓" : "!");
    const content = createElement("div", "verification-copy");
    const heading = createElement(
        "strong",
        "",
        valid ? "Audit Chain Verified" : isEmpty ? "No Logs Yet" : (result.status || "Verification Alert")
    );
    const description = createElement(
        "span",
        "",
        result.message || "No verification details available."
    );

    content.append(heading, description);
    elements.verificationResult.replaceChildren(symbol, content);
    syncAegisTelemetry();
}

function createTableCell(value) {
    return createElement("td", "", value ?? "");
}

function getFilteredEvents() {
    if (!Array.isArray(state.events)) return [];
    if (state.severityFilter === "ALL") return state.events;
    return state.events.filter(
        (ev) => String(ev.severity || "").toLowerCase() === state.severityFilter.toLowerCase()
    );
}

function renderKernelStream(events) {
    if (!elements.kernelStreamBody) return;
    elements.kernelStreamBody.replaceChildren();

    if (!Array.isArray(events) || events.length === 0) {
        const line = createElement("div", "terminal-line");
        const timeSpan = createElement("span", "t-time", state.monitoring ? "[ACTIVE]" : "[OFF]");
        line.append(
            timeSpan,
            document.createTextNode(
                state.monitoring
                    ? ` Watching ${state.protectedPath} for file changes.`
                    : " Monitoring is currently off. Pick a folder to start."
            )
        );
        elements.kernelStreamBody.appendChild(line);
        return;
    }

    for (const ev of events.slice(0, 4)) {
        const line = createElement("div", "terminal-line");
        const parsedDate = getEventDate(ev);
        const timeStr = parsedDate
            ? parsedDate.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
            : "LIVE";
        const sev = String(ev.severity || "Low");
        const sevClass = sev === "Critical" || sev === "High" ? "t-crit" : "t-warn";

        line.append(
            createElement("span", "t-time", `[${timeStr}]`),
            createElement("span", sevClass, `[${String(ev.event_type || "").toUpperCase()} · ${sev.toUpperCase()}] `),
            document.createTextNode(`${ev.file_path || "unknown_target"}`)
        );
        elements.kernelStreamBody.appendChild(line);
    }
}

function renderEvents(events) {
    elements.eventsTableBody.replaceChildren();
    renderKernelStream(events);

    if (!Array.isArray(events) || events.length === 0) {
        const row = createElement("tr");
        const cell = createElement(
            "td",
            "empty-table",
            state.severityFilter === "ALL"
                ? "No security events recorded yet."
                : `No ${state.severityFilter} severity events found.`
        );
        cell.colSpan = 5;
        row.appendChild(cell);
        elements.eventsTableBody.appendChild(row);
        return;
    }

    for (const event of events) {
        const row = createElement("tr");
        row.title = "Click to inspect full SHA-256 block details";
        row.addEventListener("click", () => openEventDetailModal(event));

        row.appendChild(createTableCell(`#${event.id}`));
        row.appendChild(createTableCell(String(event.event_type || "").toUpperCase()));

        const pathCell = createTableCell(event.file_path);
        pathCell.title = event.file_path || "";
        row.appendChild(pathCell);

        const severityCell = createElement("td");
        const severity = String(event.severity || "Low");
        severityCell.appendChild(
            createElement("span", `severity ${severity.toLowerCase()}`, severity)
        );

        row.appendChild(severityCell);
        row.appendChild(createTableCell(formatTimestamp(event.created_at)));
        elements.eventsTableBody.appendChild(row);
    }
}

/* =========================================================
   ACTIVITY CHART: SYNCHRONIZED 12-HOUR & 7-DAY SLOTS
   ========================================================= */
function renderActivityChart(events) {
    elements.activityChart.replaceChildren();

    const is12h = state.activityMode === "12h";
    const container = createElement("div", "activity-visualization");

    const topBar = createElement("div", "chart-header-controls");
    topBar.style.display = "flex";
    topBar.style.alignItems = "center";
    topBar.style.justifyContent = "space-between";
    topBar.style.gap = "10px";
    topBar.style.flexWrap = "wrap";

    const title = createElement("div", "chart-legend");
    title.append(
        createElement("span", "chart-legend-dot"),
        createElement(
            "span",
            "",
            is12h
                ? "Last 12 Hours (Synced to Local Clock)"
                : "Last 7 Days (Daily Events)"
        )
    );

    const toggleGroup = createElement("div", "window-toggle-group");
    toggleGroup.style.display = "inline-flex";
    toggleGroup.style.gap = "6px";

    const btn7d = createElement("button", "copy-hash-btn", "7 Days");
    btn7d.type = "button";
    if (!is12h) {
        btn7d.style.borderColor = "#10b981";
        btn7d.style.color = "#10b981";
    }
    btn7d.addEventListener("click", () => {
        state.activityMode = "7d";
        renderActivityChart(state.events);
    });

    const btn12h = createElement("button", "copy-hash-btn", "Last 12 Hrs");
    btn12h.type = "button";
    if (is12h) {
        btn12h.style.borderColor = "#06b6d4";
        btn12h.style.color = "#06b6d4";
    }
    btn12h.addEventListener("click", () => {
        state.activityMode = "12h";
        renderActivityChart(state.events);
    });

    toggleGroup.append(btn7d, btn12h);
    topBar.append(title, toggleGroup);

    const chart = createElement("div", "activity-bars");
    const now = new Date();
    const buckets = [];

    if (is12h) {
        chart.style.gridTemplateColumns = "repeat(12, minmax(0, 1fr))";
        chart.style.gap = "6px";

        const currentHourStart = new Date(now);
        currentHourStart.setMinutes(0, 0, 0);

        for (let i = 11; i >= 0; i--) {
            const slotStart = new Date(currentHourStart.getTime() - i * 3600 * 1000);
            const slotEnd = new Date(slotStart.getTime() + 3600 * 1000);

            const hrLabel = slotStart.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
            const fullDateTime = `${slotStart.toLocaleDateString([], { month: "short", day: "numeric" })} · ${hrLabel}`;

            buckets.push({
                start: slotStart,
                end: slotEnd,
                label: hrLabel,
                tooltip: fullDateTime,
                count: 0
            });
        }

        for (const event of events) {
            const dt = getEventDate(event);
            if (!dt) continue;
            const slot = buckets.find((b) => dt >= b.start && dt < b.end);
            if (slot) slot.count += 1;
        }
    } else {
        chart.style.gridTemplateColumns = "repeat(7, minmax(0, 1fr))";
        chart.style.gap = "12px";

        for (let i = 6; i >= 0; i--) {
            const date = new Date(now);
            date.setHours(0, 0, 0, 0);
            date.setDate(date.getDate() - i);
            const dayShort = date.toLocaleDateString(undefined, { weekday: "short" });
            const dateShort = date.toLocaleDateString(undefined, { month: "short", day: "numeric" });

            buckets.push({
                date,
                label: `${dayShort} ${date.getDate()}`,
                tooltip: `${dayShort}, ${dateShort}`,
                count: 0
            });
        }

        for (const event of events) {
            const dt = getEventDate(event);
            if (!dt) continue;
            const matchingDay = buckets.find(
                (b) => b.date.toDateString() === dt.toDateString()
            );
            if (matchingDay) matchingDay.count += 1;
        }
    }

    const maximum = Math.max(1, ...buckets.map((b) => b.count));

    for (const bucket of buckets) {
        const column = createElement("div", "activity-column");
        column.title = `${bucket.tooltip}: ${bucket.count} event(s)`;

        const count = createElement("span", "activity-count", bucket.count);
        const track = createElement("div", "activity-track");
        const bar = createElement("div", "activity-bar");

        bar.style.height = bucket.count > 0
            ? `${Math.max(12, (bucket.count / maximum) * 100)}%`
            : "4px";

        if (is12h && bucket.count > 0) {
            bar.style.background = "linear-gradient(180deg, #06b6d4 0%, #0284c7 100%)";
            bar.style.boxShadow = "0 0 14px rgba(6, 182, 212, 0.35)";
        }

        if (bucket.count === 0) bar.style.opacity = "0.22";

        track.appendChild(bar);

        const label = createElement("span", "activity-day", bucket.label);
        if (is12h) {
            label.style.fontSize = "8.5px";
        }

        column.append(count, track, label);
        chart.appendChild(column);
    }

    const last1hCount = events.filter((e) => {
        const dt = getEventDate(e);
        return dt && now.getTime() - dt.getTime() <= 3600 * 1000;
    }).length;

    container.append(
        topBar,
        chart,
        createElement(
            "div",
            "chart-data-note",
            `Local time synced (${now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}) · Last 1 hr events: ${last1hCount} · Hover any bar for exact time`
        )
    );

    elements.activityChart.appendChild(container);
}

/* =========================================================
   SEVERITY CHART: ALL EVENTS + LIVE LAST 1 HOUR TOGGLE
   ========================================================= */
function renderSeverityChart(events) {
    elements.severityChart.replaceChildren();

    const nowMs = Date.now();
    const last1hEvents = events.filter((ev) => {
        const dt = getEventDate(ev);
        return dt && nowMs - dt.getTime() <= 3600 * 1000;
    });

    const isLast1h = state.severityScope === "1h";
    const activeSet = isLast1h ? last1hEvents : events;

    const counts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
    for (const event of activeSet) {
        const key = String(event.severity || "");
        const normalized = key.charAt(0).toUpperCase() + key.slice(1).toLowerCase();
        if (Object.hasOwn(counts, normalized)) {
            counts[normalized] += 1;
        }
    }

    const total = activeSet.length;
    const container = createElement("div", "severity-visualization");

    const scopeBar = createElement("div", "chart-header-controls");
    scopeBar.style.display = "flex";
    scopeBar.style.alignItems = "center";
    scopeBar.style.justifyContent = "space-between";
    scopeBar.style.gap = "8px";
    scopeBar.style.marginBottom = "12px";

    const scopeNote = createElement(
        "span",
        "chart-data-note",
        isLast1h
            ? `Live window: Last 1 Hour (${last1hEvents.length} events)`
            : `All recorded events (${events.length} total · ${last1hEvents.length} in last 1 hr)`
    );

    const scopeButtons = createElement("div");
    scopeButtons.style.display = "inline-flex";
    scopeButtons.style.gap = "6px";

    const allBtn = createElement("button", "copy-hash-btn", "All");
    allBtn.type = "button";
    if (!isLast1h) {
        allBtn.style.borderColor = "#10b981";
        allBtn.style.color = "#10b981";
    }
    allBtn.addEventListener("click", () => {
        state.severityScope = "all";
        renderSeverityChart(state.events);
    });

    const live1hBtn = createElement("button", "copy-hash-btn", "Last 1 Hr");
    live1hBtn.type = "button";
    if (isLast1h) {
        live1hBtn.style.borderColor = "#10b981";
        live1hBtn.style.color = "#10b981";
    }
    live1hBtn.addEventListener("click", () => {
        state.severityScope = "1h";
        renderSeverityChart(state.events);
    });

    scopeButtons.append(allBtn, live1hBtn);
    scopeBar.append(scopeNote, scopeButtons);
    container.appendChild(scopeBar);

    const distribution = createElement("div", "severity-distribution");

    const donutWrap = createElement("div", "severity-donut-wrap");
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 100 100");
    svg.setAttribute("class", "severity-donut-svg");

    const radius = 38;
    const circumference = 2 * Math.PI * radius;

    const bgCircle = document.createElementNS(svgNS, "circle");
    bgCircle.setAttribute("cx", "50");
    bgCircle.setAttribute("cy", "50");
    bgCircle.setAttribute("r", String(radius));
    bgCircle.setAttribute("fill", "none");
    bgCircle.setAttribute("stroke", "rgba(255,255,255,0.07)");
    bgCircle.setAttribute("stroke-width", "10");
    svg.appendChild(bgCircle);

    let offset = 0;
    if (total > 0) {
        for (const sev of SEVERITIES) {
            const count = counts[sev];
            if (count === 0) continue;
            const segmentLength = (count / total) * circumference;

            const seg = document.createElementNS(svgNS, "circle");
            seg.setAttribute("cx", "50");
            seg.setAttribute("cy", "50");
            seg.setAttribute("r", String(radius));
            seg.setAttribute("fill", "none");
            seg.setAttribute("stroke", SEVERITY_COLORS[sev]);
            seg.setAttribute("stroke-width", "10");
            seg.setAttribute("stroke-dasharray", `${segmentLength} ${circumference}`);
            seg.setAttribute("stroke-dashoffset", String(-offset));
            svg.appendChild(seg);

            offset += segmentLength;
        }
    }

    const totalDisplay = createElement("div", "severity-total");
    totalDisplay.append(
        createElement("strong", "", total),
        createElement("span", "", isLast1h ? "1H EVENTS" : "EVENTS")
    );

    donutWrap.append(svg, totalDisplay);

    const legend = createElement("div", "severity-legend");
    for (const severity of SEVERITIES) {
        const count = counts[severity];
        const percentage = total ? (count / total) * 100 : 0;
        const item = createElement("div", "severity-item");
        const top = createElement("div", "severity-item-top");
        const label = createElement("span", "severity-name");

        const dot = createElement("span", "severity-dot");
        dot.style.background = SEVERITY_COLORS[severity];
        label.append(dot, document.createTextNode(severity));

        top.append(
            label,
            createElement("strong", "", `${count} · ${percentage.toFixed(0)}%`)
        );

        const track = createElement("div", "severity-track");
        const fill = createElement("div", "severity-fill");
        fill.style.width = `${percentage}%`;
        fill.style.background = SEVERITY_COLORS[severity];

        track.appendChild(fill);
        item.append(top, track);
        legend.appendChild(item);
    }

    distribution.append(donutWrap, legend);
    container.appendChild(distribution);
    elements.severityChart.appendChild(container);
}

function renderAuditChain(events) {
    elements.auditChain.replaceChildren();

    if (!events.length) {
        const empty = createElement("div", "empty-visual");
        empty.append(
            createElement("div", "empty-visual-icon", "⛓"),
            createElement("strong", "", "No audit records yet"),
            createElement(
                "span",
                "",
                "Chained hash records will appear once file events are logged."
            )
        );
        elements.auditChain.appendChild(empty);
        return;
    }

    const container = createElement("div", "audit-visualization");
    const chronologicalEvents = [...events].reverse().slice(-5);

    chronologicalEvents.forEach((event, index) => {
        if (index > 0) {
            const connector = createElement("div", "audit-chain-connector");
            connector.append(
                createElement("span", "connector-line"),
                createElement("span", "", "LINKED TO PREVIOUS HASH")
            );
            container.appendChild(connector);
        }

        const record = createElement("div", "audit-record");
        const marker = createElement("div", "audit-record-marker", "⛓");
        const details = createElement("div", "audit-record-details");

        const header = createElement("div", "audit-record-header");
        header.append(
            createElement(
                "strong",
                "",
                `BLOCK #${event.id} · ${String(event.event_type || "").toUpperCase()}`
            ),
            createElement(
                "span",
                `severity ${String(event.severity || "Low").toLowerCase()}`,
                event.severity || "Low"
            )
        );

        const pathLine = createElement(
            "div",
            "audit-file-path",
            event.file_path || "Unknown file"
        );

        const hashRow = createElement("div", "audit-hash-row");
        const hashValue = event.current_hash || "Hash unavailable";
        const hashCode = createElement("code", "audit-hash", `SHA-256: ${hashValue}`);

        const copyBtn = createElement("button", "copy-hash-btn", "Copy Hash");
        copyBtn.type = "button";
        copyBtn.addEventListener("click", async () => {
            try {
                await navigator.clipboard.writeText(hashValue);
                copyBtn.textContent = "Copied ✓";
                setTimeout(() => { copyBtn.textContent = "Copy Hash"; }, 1600);
            } catch {
                copyBtn.textContent = "Unavailable";
            }
        });

        hashRow.append(hashCode, copyBtn);
        details.append(header, pathLine, hashRow);
        record.append(marker, details);
        container.appendChild(record);
    });

    const note = createElement(
        "div",
        "chart-data-note",
        `Showing latest ${chronologicalEvents.length} blocks. Use Verify Audit Chain above to check full integrity.`
    );
    note.style.marginTop = "12px";
    container.appendChild(note);

    elements.auditChain.appendChild(container);
}

function renderAnalytics(events) {
    renderActivityChart(events);
    renderSeverityChart(events);
    renderAuditChain(events);
}

async function loadStatus() {
    const data = await apiRequest("/api/status");
    updateMonitoringStatus(data.running);

    state.baselineTotal = data.baseline_files ?? 0;
    animateNumber(elements.baselineCount, state.baselineTotal);

    state.protectedPath = data.protected_folder || "No folder selected";
    elements.protectedFolder.textContent = state.protectedPath;

    if (data.audit_verification) {
        updateVerification(data.audit_verification);
    }
}

async function loadEvents() {
    if (elements.refreshArrow) elements.refreshArrow.classList.add("spinning");

    try {
        const data = await apiRequest("/api/events?limit=500");
        const rawList = Array.isArray(data.events) ? data.events : [];
        const nextEvents = normalizeEventsSeverity(rawList);

        if (
            state.lastKnownEventCount !== null &&
            nextEvents.length > state.lastKnownEventCount
        ) {
            aegisEngine.pulse();
            const newestEvent = nextEvents[0];
            if (
                state.monitoring &&
                newestEvent &&
                String(newestEvent.severity || "").toLowerCase() === "critical"
            ) {
                state.activeCriticalBreach = true;
            }
        } else if (!state.monitoring) {
            state.activeCriticalBreach = false;
        }

        state.lastKnownEventCount = nextEvents.length;
        state.events = nextEvents;
        animateNumber(elements.eventCount, state.events.length);

        renderNotifications(state.events);
        renderEvents(getFilteredEvents());
        renderAnalytics(state.events);
        syncAegisTelemetry();
    } finally {
        if (elements.refreshArrow) {
            setTimeout(() => elements.refreshArrow.classList.remove("spinning"), 350);
        }
    }
}

async function refreshDashboard() {
    try {
        await Promise.all([loadStatus(), loadEvents()]);
    } catch (error) {
        showMessage(error.message, "error");
    }
}

async function exportForensicReport() {
    if (elements.exportReportBtn) elements.exportReportBtn.disabled = true;
    if (elements.settingsExportPdf) elements.settingsExportPdf.disabled = true;
    showMessage("Generating PDF report with recent changes, severity scale & charts...");

    try {
        const response = await fetch("/api/report/pdf");
        if (!response.ok) {
            throw new Error("PDF report endpoint returned an error.");
        }

        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `VigilChain_Report_${Date.now()}.pdf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);

        showMessage("PDF report downloaded successfully.", "success");
    } catch (error) {
        showMessage(`PDF export failed: ${error.message}`, "error");
    } finally {
        if (elements.exportReportBtn) elements.exportReportBtn.disabled = false;
        if (elements.settingsExportPdf) elements.settingsExportPdf.disabled = false;
    }
}

async function browseForFolder() {
    if (state.monitoring || state.requestInProgress) return;

    elements.browseButton.disabled = true;
    elements.browseButton.textContent = "Opening...";

    try {
        const result = await apiRequest("/api/select-folder", {
            method: "POST",
            body: JSON.stringify({})
        });

        if (result.cancelled) {
            showMessage("Folder selection cancelled.");
            return;
        }

        elements.folderPath.value = result.folder_path;
        elements.protectedFolder.textContent = result.folder_path;
        showMessage("Folder selected. Click Start Protection to begin.", "success");
    } catch (error) {
        showMessage(error.message, "error");
    } finally {
        elements.browseButton.disabled = state.monitoring;
        elements.browseButton.textContent = "Browse";
    }
}

async function startProtection(event) {
    event.preventDefault();
    if (state.requestInProgress) return;

    const folderPath = elements.folderPath.value.trim();
    if (!folderPath) {
        showMessage("Please select a folder first.", "error");
        return;
    }

    state.requestInProgress = true;
    setButtonLoading(elements.startButton, true, "Start Protection");

    try {
        const result = await apiRequest("/api/protect", {
            method: "POST",
            body: JSON.stringify({ folder_path: folderPath })
        });

        state.activeCriticalBreach = false;
        state.sessionStartedAtMs = Date.now();
        aegisEngine.pulse();
        showMessage(result.message, "success");
        await refreshDashboard();
    } catch (error) {
        showMessage(error.message, "error");
    } finally {
        state.requestInProgress = false;
        setButtonLoading(elements.startButton, false, "Start Protection");
        await refreshDashboard();
    }
}

async function stopProtection() {
    if (state.requestInProgress) return;

    state.requestInProgress = true;
    setButtonLoading(elements.stopButton, true, "Stop Monitoring");

    try {
        const result = await apiRequest("/api/stop", { method: "POST" });
        state.activeCriticalBreach = false;
        state.sessionStartedAtMs = null;
        showMessage(result.message, "success");
    } catch (error) {
        showMessage(error.message, "error");
    } finally {
        state.requestInProgress = false;
        await refreshDashboard();
    }
}

async function verifyAuditLog() {
    elements.verifyButton.disabled = true;
    elements.verifyButton.textContent = "Verifying...";
    aegisEngine.pulse();

    try {
        const result = await apiRequest("/api/verify");
        updateVerification(result);
        showMessage(
            "Audit chain check finished.",
            result.valid ? "success" : "error"
        );
    } catch (error) {
        if (error.data) updateVerification(error.data);
        showMessage(error.message, "error");
    } finally {
        elements.verifyButton.disabled = false;
        elements.verifyButton.textContent = "Verify Audit Chain";
    }
}

function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = state.theme;
    elements.themeIcon.textContent = state.theme === "dark" ? "☼" : "☾";

    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
        metaTheme.content = state.theme === "dark" ? "#050507" : "#f3f8f5";
    }

    try {
        localStorage.setItem("vigilchain-theme", state.theme);
    } catch {
        // Ignore storage errors
    }
}

function toggleTheme() {
    applyTheme(state.theme === "dark" ? "light" : "dark");
}

function initializeTheme() {
    let savedTheme = "dark";
    try {
        const storedTheme = localStorage.getItem("vigilchain-theme");
        if (storedTheme === "light" || storedTheme === "dark") {
            savedTheme = storedTheme;
        }
    } catch {
        savedTheme = "dark";
    }
    applyTheme(savedTheme);
}

function setActiveNavLink(sectionName) {
    elements.navigationLinks.forEach((link) => {
        link.classList.toggle("active", link.dataset.section === sectionName);
    });

    const titles = {
        overview: "Overview",
        integrity: "File Integrity",
        analytics: "Activity & Severity",
        alerts: "Security Events",
        audit: "Audit Chain",
        architecture: "System Architecture",
        settings: "Settings",
        about: "About & Team"
    };

    elements.pageTitle.textContent = titles[sectionName] || "Overview";
}

function navigateTo(sectionName) {
    const isSecondary = ["architecture", "settings", "about"].includes(sectionName);

    document.querySelectorAll(".page-section, .secondary-section").forEach((section) => {
        section.classList.remove("active-section");
    });

    const activeId = isSecondary ? sectionName : "overview";
    const activeEl = document.getElementById(activeId);
    if (activeEl) activeEl.classList.add("active-section");

    setActiveNavLink(sectionName);
    elements.sidebar.classList.remove("open");

    if (!isSecondary && sectionName !== "overview") {
        const target = document.getElementById(sectionName);
        if (target) {
            state.programmaticScrollUntil = Date.now() + 900;
            window.setTimeout(() => {
                target.scrollIntoView({ behavior: "smooth", block: "start" });
            }, 30);
        }
    } else {
        state.programmaticScrollUntil = Date.now() + 500;
        window.scrollTo({ top: 0, behavior: "smooth" });
    }
}

function updateScrollSpy() {
    if (!state.scrollSpyEnabled) return;
    if (Date.now() < state.programmaticScrollUntil) return;

    const overviewSection = document.getElementById("overview");
    if (!overviewSection || !overviewSection.classList.contains("active-section")) return;

    const targets = Array.from(document.querySelectorAll(".scroll-spy-target"));
    if (!targets.length) return;

    const scrollPos = window.scrollY + 150;
    if (window.scrollY < 160) {
        setActiveNavLink("overview");
        return;
    }

    let currentSection = "overview";
    for (const el of targets) {
        const top = el.offsetTop;
        if (scrollPos >= top) {
            currentSection = el.dataset.spyLabel || el.id;
        }
    }

    setActiveNavLink(currentSection);
}

function initializeScrollSpy() {
    window.addEventListener("scroll", updateScrollSpy, { passive: true });
}

function initializeFlipCards() {
    document.querySelectorAll(".flip-card").forEach((card) => {
        const toggleFlip = () => card.classList.toggle("is-flipped");
        card.addEventListener("click", toggleFlip);
        card.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                toggleFlip();
            }
        });
    });
}

function restartPolling() {
    if (state.refreshInterval) {
        window.clearInterval(state.refreshInterval);
    }
    state.refreshInterval = window.setInterval(refreshDashboard, state.pollMs);
}

function initializeSettings() {
    try {
        const savedPoll = localStorage.getItem("vigilchain-poll-ms");
        if (savedPoll && ["3000", "5000", "10000"].includes(savedPoll)) {
            state.pollMs = Number(savedPoll);
            if (elements.pollIntervalSelect) elements.pollIntervalSelect.value = savedPoll;
        }

        const savedWin = localStorage.getItem("vigilchain-window-mode");
        if (savedWin && ["7d", "12h"].includes(savedWin)) {
            state.activityMode = savedWin;
            if (elements.defaultWindowSelect) elements.defaultWindowSelect.value = savedWin;
        }

        const savedSpy = localStorage.getItem("vigilchain-scroll-spy");
        if (savedSpy === "false") {
            state.scrollSpyEnabled = false;
            if (elements.scrollSpyToggle) elements.scrollSpyToggle.textContent = "Scroll Sync: OFF";
        }
    } catch {
        // Ignore storage restrictions
    }

    if (elements.pollIntervalSelect) {
        elements.pollIntervalSelect.addEventListener("change", (e) => {
            state.pollMs = Number(e.target.value) || 5000;
            try { localStorage.setItem("vigilchain-poll-ms", String(state.pollMs)); } catch {}
            restartPolling();
        });
    }

    if (elements.defaultWindowSelect) {
        elements.defaultWindowSelect.addEventListener("change", (e) => {
            state.activityMode = e.target.value === "12h" ? "12h" : "7d";
            try { localStorage.setItem("vigilchain-window-mode", state.activityMode); } catch {}
            renderActivityChart(state.events);
        });
    }

    if (elements.scrollSpyToggle) {
        elements.scrollSpyToggle.addEventListener("click", () => {
            state.scrollSpyEnabled = !state.scrollSpyEnabled;
            elements.scrollSpyToggle.textContent = `Scroll Sync: ${state.scrollSpyEnabled ? "ON" : "OFF"}`;
            try { localStorage.setItem("vigilchain-scroll-spy", String(state.scrollSpyEnabled)); } catch {}
            if (state.scrollSpyEnabled) updateScrollSpy();
        });
    }

    if (elements.settingsExportPdf) {
        elements.settingsExportPdf.addEventListener("click", exportForensicReport);
    }
}

function initializeNavigation() {
    elements.navigationLinks.forEach((link) => {
        link.addEventListener("click", (event) => {
            event.preventDefault();
            const sectionName = link.dataset.section;
            navigateTo(sectionName);
            history.replaceState(null, "", `#${sectionName}`);
        });
    });

    const initialSection = window.location.hash.slice(1);
    const validSections = [
        "overview",
        "integrity",
        "analytics",
        "alerts",
        "audit",
        "architecture",
        "settings",
        "about"
    ];
    if (validSections.includes(initialSection)) {
        navigateTo(initialSection);
    }
}

function initializeControls() {
    elements.protectionForm.addEventListener("submit", startProtection);
    elements.browseButton.addEventListener("click", browseForFolder);
    elements.stopButton.addEventListener("click", stopProtection);
    elements.verifyButton.addEventListener("click", verifyAuditLog);
    elements.refreshEvents.addEventListener("click", loadEvents);
    if (elements.severityFilter) {
        elements.severityFilter.addEventListener("change", (e) => {
            state.severityFilter = e.target.value;
            renderEvents(getFilteredEvents());
        });
    }
    elements.themeToggle.addEventListener("click", toggleTheme);
    elements.settingsThemeToggle.addEventListener("click", toggleTheme);
    if (elements.exportReportBtn) {
        elements.exportReportBtn.addEventListener("click", exportForensicReport);
    }
    elements.menuToggle.addEventListener("click", () => elements.sidebar.classList.toggle("open"));
}

function initializeDashboard() {
    initializeTheme();
    initializeSettings();
    initializeNavigation();
    initializeScrollSpy();
    initializeFlipCards();
    initializeMouseMotion();
    initializeControls();
    initializeEnhancements();
    refreshDashboard();
    restartPolling();
}

initializeDashboard();