/*
 * Copyright (C) 2026 Karamazov NGFW Contributors
 * All rights reserved.
 */
(function (root) {
    "use strict";

    var MAX_STREAM_ROWS = 200;
    var MAX_SEEN_IDS = 1000;
    var DASHBOARD_PREVIEW_ROWS = 20;
    var BASE_BACKOFF_MS = 1000;
    var MAX_BACKOFF_MS = 30000;
    var POLL_INTERVAL_MS = 10000;

    var DAEMON_ORDER = [
        "karamazov_dpid",
        "karamazov_enforcer",
        "karamazov_heuristics",
        "karamazov_avd",
        "karamazov_icapd",
        "karamazov_watchdog"
    ];

    var DAEMON_ROLES = {
        karamazov_dpid: "Application detection (DPI)",
        karamazov_enforcer: "Applies firewall bans",
        karamazov_heuristics: "Behaviour checks",
        karamazov_avd: "File scanning (ClamAV, YARA)",
        karamazov_icapd: "Web proxy scanning (opt-in per zone)",
        karamazov_watchdog: "Self-test and recovery"
    };

    // The same names as in notifier.py.
    var DETECTOR_LABELS = {
        c2_beacon: "Regular contact with one server",
        lateral_recon: "Scanning or login attempts",
        exfil_asymmetry: "Unusually large upload",
        automated_recon: "Automated probing of a web server",
        ml_adaptive_device: "Unusual for this device",
        ml_zeroday_flow: "Unusual connection",
        threat_intel_domain: "On a threat list",
        nrd_nod: "New or rare domain",
        dga_dns_tunnel: "Random-looking names or DNS tunnel",
        rogue_doh_dot: "Encrypted DNS past your resolver",
        ja4_anomaly: "Unusual TLS fingerprint",
        ech_tls_downgrade: "Weak or odd TLS",
        port_proto_mismatch: "Unexpected protocol on a port",
        deception_canary: "Decoy port touched",
        av_verdict: "Malware in a file",
        ids_alert: "Known attack pattern",
        dpi_verdict: "Application rule"
    };

    var ACTION_LABELS = {
        alert: "Reported only",
        silenced: "Silenced",
        kill_ban_short: "Blocked (short)",
        kill_ban_long: "Blocked (long)",
        monitor_would_ban_short: "Would block (short)",
        monitor_would_ban_long: "Would block (long)",
        ban: "Blocked",
        drop_rst: "Connection cut off"
    };

    var BAN_ERRORS = {
        blocked_protected: "This address is protected (this firewall, a gateway, a DNS server or your protected networks), so it is never blocked.",
        blocked_internal_default: "This is an address inside your own networks. Blocking those is off (Inspection page).",
        invalid_target: "This is not an address, or the network is too large (at most /24, or /64 for IPv6).",
        command_failed: "The firewall did not accept the block. The system log says why.",
        enforcer_unreachable: "The blocking service (karamazov_enforcer) is not running."
    };

    var SERVICE_ENDPOINTS = {
        start: "/api/karamazov/service/start",
        stop: "/api/karamazov/service/stop",
        restart: "/api/karamazov/service/restart",
        reconfigure: "/api/karamazov/service/reconfigure"
    };

    var ENTITY_MAP = {
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        "\"": "&quot;",
        "'": "&#39;"
    };

    /**
     * Escape plain text for non-HTML Bootgrid/Tabulator formatter cells.
     */
    function escapeText(value) {
        if (value === null || value === undefined) {
            return "";
        }
        return String(value).replace(/[&<>"']/g, function (ch) {
            return ENTITY_MAP[ch] || ch;
        });
    }

    /**
     * Safe Bootgrid formatter that outputs only escaped text.
     */
    function karamazovSafeTextFormatter(column, row) {
        var val = row && column && column.id ? row[column.id] : "";
        return escapeText(val);
    }

    /**
     * Validate an IPv4/IPv6 address or bounded CIDR matching ThreatsController.
     */
    function isValidIpOrCidr(raw) {
        if (typeof raw !== "string") {
            return false;
        }
        var candidate = raw.trim();
        if (candidate.length === 0 || candidate.length > 49) {
            return false;
        }
        var parts = candidate.split("/");
        if (parts.length > 2) {
            return false;
        }
        var ip = parts[0];
        var isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip);
        if (isV4) {
            var octets = ip.split(".");
            for (var i = 0; i < 4; i += 1) {
                var num = Number(octets[i]);
                if (!Number.isInteger(num) || num < 0 || num > 255) {
                    return false;
                }
            }
            if (parts.length === 2) {
                if (!/^\d{1,2}$/.test(parts[1])) {
                    return false;
                }
                var p4 = Number(parts[1]);
                return p4 >= 24 && p4 <= 32;
            }
            return true;
        }
        var isV6 = ip.indexOf(":") !== -1 && /^[0-9a-fA-F:]+$/.test(ip);
        if (!isV6) {
            return false;
        }
        if (parts.length === 2) {
            if (!/^\d{1,3}$/.test(parts[1])) {
                return false;
            }
            var p6 = Number(parts[1]);
            return p6 >= 64 && p6 <= 128;
        }
        return true;
    }

    /**
     * Validate strict 64-character SHA-256 hex digest.
     */
    function isValidSha256(raw) {
        return typeof raw === "string" && /^[a-fA-F0-9]{64}$/.test(raw.trim());
    }

    /**
     * Compute bounded exponential backoff delay for SSE reconnects.
     */
    function nextBackoffMs(attempt) {
        var safeAttempt = Math.max(0, Math.min(10, Number(attempt) || 0));
        return Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * Math.pow(2, safeAttempt));
    }

    /**
     * Create an element with safe textContent and optional CSS class.
     */
    function el(tag, className, textValue) {
        var node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (textValue !== undefined && textValue !== null) {
            node.textContent = String(textValue);
        }
        return node;
    }

    /**
     * Format UNIX seconds timestamp in UTC without locale HTML side effects.
     */
    function formatUtcTimestamp(tsSeconds) {
        var num = Number(tsSeconds);
        if (!Number.isFinite(num) || num <= 0) {
            return "-";
        }
        return new Date(num * 1000).toISOString().replace("T", " ").slice(0, 19);
    }

    /**
     * Display a status banner using textContent only.
     */
    function showBanner(kind, message) {
        var banner = document.getElementById("karamazov-status-banner");
        if (!banner) {
            return;
        }
        var cls = "alert alert-info";
        if (kind === "success") {
            cls = "alert alert-success";
        } else if (kind === "warning") {
            cls = "alert alert-warning";
        } else if (kind === "danger" || kind === "error") {
            cls = "alert alert-danger";
        }
        banner.className = cls;
        banner.textContent = String(message || "");
        // The buttons of a long form are far below it.
        if (typeof banner.getBoundingClientRect === "function" && typeof banner.scrollIntoView === "function") {
            var box = banner.getBoundingClientRect();
            if (box.bottom < 0 || box.top > (root.innerHeight || 0)) {
                banner.scrollIntoView({ block: "center" });
            }
        }
    }

    /**
     * Issue a GET request with the helper of OPNsense.
     */
    function apiGet(url, params) {
        return new Promise(function (resolve, reject) {
            root.ajaxGet(url, params || {}, function (data, status) {
                if (status !== "success") {
                    reject(new Error("GET failed for " + url));
                    return;
                }
                resolve(data || {});
            });
        });
    }

    /**
     * Format error details from API responses safely for plain-text banner display.
     */
    function formatApiError(res, fallbackMsg) {
        if (res && Array.isArray(res.errors) && res.errors.length > 0) {
            return res.errors.map(function (item) { return String(item); }).join("; ");
        }
        if (res && (res.message || res.error || res.status)) {
            return String(res.message || res.error || res.status);
        }
        return fallbackMsg || "Request failed.";
    }

    /**
     * Track seen threat IDs in a bounded Set (FIFO eviction at MAX_SEEN_IDS).
     */
    function trackSeenId(seenSet, rawId, maxSize) {
        if (rawId === undefined || rawId === null) {
            return false;
        }
        var key = String(rawId);
        if (seenSet.has(key)) {
            return true;
        }
        var cap = Math.max(1, Number(maxSize) || MAX_SEEN_IDS);
        while (seenSet.size >= cap) {
            var oldest = seenSet.values().next().value;
            seenSet.delete(oldest);
        }
        seenSet.add(key);
        return false;
    }

    /**
     * Issue a POST request with the helper of OPNsense, which adds the CSRF token.
     */
    var underWay = {};
    function apiPost(url, payload) {
        // A second click while the first is still at work gets the same answer and does nothing twice.
        var key = url + JSON.stringify(payload || {});
        if (underWay[key]) {
            return underWay[key];
        }
        function over() { delete underWay[key]; }
        underWay[key] = new Promise(function (resolve, reject) {
            root.ajaxCall(url, payload || {}, function (data, status) {
                if (status !== "success") {
                    reject(new Error("POST failed for " + url));
                    return;
                }
                resolve(data || {});
            });
        });
        underWay[key].then(over, over);
        return underWay[key];
    }

    // Forms that show the stored settings. Saving any other would write empty fields over them.
    var loadedForms = {};
    var NOT_LOADED = "The settings could not be loaded, so nothing is saved. Reload the page and try again.";

    /**
     * Load a standard OPNsense Volt form via mapDataToFormUI.
     */
    function loadForm(formId) {
        if (typeof root.mapDataToFormUI === "function") {
            var map = {};
            map[formId] = "/api/karamazov/settings/get";
            loadedForms[formId] = false;
            return root.mapDataToFormUI(map).done(function (data) {
                loadedForms[formId] = Boolean(data && data[formId]);
                if (!loadedForms[formId]) {
                    showBanner("danger", NOT_LOADED);
                }
                if (typeof root.formatTokenizersUI === "function") {
                    root.formatTokenizersUI();
                }
                if (root.jQuery && root.jQuery.fn && typeof root.jQuery.fn.selectpicker === "function") {
                    root.jQuery(".selectpicker").selectpicker("refresh");
                }
            });
        }
        return apiGet("/api/karamazov/settings/get");
    }

    /**
     * Save a standard OPNsense Volt form via saveFormToEndpoint.
     */
    function saveForm(formId, onSaved) {
        if (typeof root.saveFormToEndpoint === "function") {
            if (!loadedForms[formId]) {
                showBanner("danger", NOT_LOADED);
                return;
            }
            root.saveFormToEndpoint("/api/karamazov/settings/set", formId, function (data) {
                if (typeof onSaved === "function") {
                    onSaved(data);
                } else {
                    showBanner("success", "Saved, but not in use yet. Choose Save and apply to use the settings.");
                }
            }, false, function () {
                showBanner("danger", "Not saved. Correct the marked fields and try again.");
            });
            return;
        }
        showBanner("warning", "OPNsense form helper unavailable in this environment.");
    }

    /**
     * What is on the screen is what gets used: save the form, then apply. Nothing is applied when it cannot be saved.
     */
    function saveAndApply(formId, onApplied) {
        saveForm(formId, function () {
            triggerReconfigure().then(onApplied || function () {});
        });
    }

    /**
     * Trigger preflight-validated reconfigure and display errors cleanly.
     */
    function triggerReconfigure() {
        showBanner("info", "Checking the settings and applying them...");
        return apiPost("/api/karamazov/service/reconfigure", {}).then(function (res) {
            if (res && (res.result === "ok" || res.status === "ok")) {
                showBanner("success", "The settings are in use.");
            } else if (res && res.status === "partial") {
                showBanner("warning", String(res.message || "Applied, but not everything took effect."));
            } else {
                showBanner("danger", formatApiError(res, "The settings were not applied."));
            }
            return res;
        }).catch(function (err) {
            showBanner("danger", err.message || "Reconfigure request failed.");
        });
    }

    /**
     * Maintain a bounded EventSource SSE stream with exponential backoff reconnect.
     */
    function createThreatStream(options) {
        var opts = options || {};
        var sinceId = Number(opts.sinceId) || 0;
        var attempt = 0;
        var paused = false;
        var closed = false;
        var source = null;
        var timer = null;

        function setBadge(stateText, cls) {
            var badge = document.getElementById("karamazov-sse-badge");
            if (!badge) {
                return;
            }
            badge.className = "label " + cls;
            badge.textContent = stateText;
        }

        function closeSource() {
            if (timer !== null) {
                root.clearTimeout(timer);
                timer = null;
            }
            if (source) {
                source.close();
                source = null;
            }
        }

        function connect() {
            if (closed || paused || document.visibilityState === "hidden" || typeof root.EventSource !== "function") {
                return;
            }
            closeSource();
            setBadge("Connecting", "label-default");
            var streamUrl = "/api/karamazov/threats/stream?since_id=" + encodeURIComponent(String(sinceId));
            source = new root.EventSource(streamUrl);
            source.onopen = function () {
                attempt = 0;
                setBadge("Live", "label-success");
            };
            source.onmessage = function (ev) {
                if (!ev || !ev.data) {
                    return;
                }
                try {
                    var item = JSON.parse(ev.data);
                    if (item && typeof item === "object") {
                        var idVal = Number(item.id);
                        if (Number.isFinite(idVal) && idVal > sinceId) {
                            sinceId = idVal;
                        }
                        if (typeof opts.onItem === "function") {
                            opts.onItem(item);
                        }
                    }
                } catch (e) {
                    // Ignore malformed keepalive/event payloads safely.
                }
            };
            source.onerror = function () {
                closeSource();
                if (closed || paused) {
                    return;
                }
                var delay = nextBackoffMs(attempt);
                attempt += 1;
                setBadge("Reconnecting (" + Math.round(delay / 1000) + "s)", "label-warning");
                timer = root.setTimeout(connect, delay);
            };
        }

        connect();
        // Each open stream holds a worker of the firewall's web server, so a page nobody sees gives it back.
        document.addEventListener("visibilitychange", function () {
            if (document.visibilityState === "hidden") {
                closeSource();
            } else if (!source) {
                connect();
            }
        });

        return {
            pause: function () {
                paused = true;
                closeSource();
                setBadge("Paused", "label-default");
            },
            resume: function () {
                paused = false;
                attempt = 0;
                connect();
            },
            isPaused: function () {
                return paused;
            },
            close: function () {
                closed = true;
                closeSource();
            }
        };
    }

    /**
     * Prepend a finding row into a table body while enforcing a strict DOM row cap.
     */
    function prependCappedRow(tbody, rowNode, maxRows) {
        if (!tbody || !rowNode) {
            return;
        }
        var cap = Math.max(1, Math.min(MAX_STREAM_ROWS, Number(maxRows) || MAX_STREAM_ROWS));
        var placeholder = typeof tbody.querySelector === "function" ? tbody.querySelector("tr.karamazov-empty-row") : null;
        if (placeholder) {
            tbody.removeChild(placeholder);
        }
        tbody.insertBefore(rowNode, tbody.firstChild);
        while (tbody.children.length > cap) {
            tbody.removeChild(tbody.lastElementChild);
        }
    }

    function scoreBadgeClass(score) {
        var n = Number(score) || 0;
        if (n >= 90) {
            return "label label-danger";
        }
        if (n >= 70) {
            return "label label-warning";
        }
        if (n >= 40) {
            return "label label-info";
        }
        return "label label-default";
    }

    /** Networks that the firewall refuses to block unless internal isolation is on. */
    function isInternalAddress(ip) {
        return /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) || /^(::1$|f[cd]|fe[89ab])/i.test(ip);
    }

    /** The address of a finding that a block is for, as query_db.py tells it. Only a row without that is judged here. */
    function blockableAddress(item) {
        if (typeof item.block_target === "string") {
            return isValidIpOrCidr(item.block_target) ? item.block_target : "";
        }
        var known = [item.dst_ip, item.src_ip].filter(function (ip) {
            return typeof ip === "string" && isValidIpOrCidr(ip);
        });
        return known.filter(function (ip) { return !isInternalAddress(ip); })[0] || known[0] || "";
    }

    function buildThreatRow(item, withControls) {
        var tr = document.createElement("tr");
        if (item.id !== undefined) {
            tr.setAttribute("data-finding-id", String(item.id));
        }
        tr.appendChild(el("td", "karamazov-num", item.id !== undefined ? item.id : "-"));
        if (withControls) {
            tr.appendChild(el("td", "karamazov-mono", formatUtcTimestamp(item.ts)));
        }
        tr.appendChild(el("td", "", item.vlan_zone || "-"));
        var detTd = el("td", "", DETECTOR_LABELS[item.detector] || item.detector || "-");
        detTd.title = String(item.detector || "");
        tr.appendChild(detTd);
        if (withControls) {
            tr.appendChild(el("td", "", item.mitre_id || "-"));
        }

        var scoreTd = document.createElement("td");
        scoreTd.appendChild(el("span", scoreBadgeClass(item.score), item.score !== undefined ? item.score : 0));
        tr.appendChild(scoreTd);

        tr.appendChild(el("td", "karamazov-mono", item.src_ip || "-"));
        var dstText = (item.dst_ip || "-") + (item.dst_port ? (":" + String(item.dst_port)) : "");
        tr.appendChild(el("td", "karamazov-mono", dstText));
        if (withControls) {
            tr.appendChild(el("td", "karamazov-summary", item.sni || "-"));
        }
        var sumTd = el("td", "karamazov-summary", item.summary || "-");
        var notes = [];
        if (Number(item.repeats) > 1) {
            notes.push("Seen " + String(item.repeats) + " times, last " + formatUtcTimestamp(item.last_ts));
        }
        if (item.hint) {
            notes.push("Only a hint: this can be ordinary use, and there is no other sign so far. Not counted above");
        }
        if (item.incident) {
            notes.push("Incident " + String(item.incident));
        }
        if (item.shown_again) {
            notes.push("Marked as a false alarm on " + formatUtcTimestamp(item.marked_before) + (item.shown_again === "ended"
                ? "; that mark has ended and this still happens" : "; it is now much larger"));
        }
        if (notes.length) {
            sumTd.appendChild(el("div", "text-muted", notes.join(". ")));
        }
        tr.appendChild(sumTd);
        var actTd = el("td", "", ACTION_LABELS[item.action] || item.action || "-");
        if (item.block_held) {
            actTd.appendChild(el("div", "text-muted", "Not blocked: " + String(item.block_held)));
        }
        tr.appendChild(actTd);

        if (withControls) {
            var ctrlTd = document.createElement("td");
            ctrlTd.className = "karamazov-actions";
            var candidateIp = blockableAddress(item);
            if (candidateIp) {
                var banBtn = el("button", "btn btn-default btn-xs karamazov-stop", "Block 15 min");
                banBtn.type = "button";
                banBtn.title = "Block " + candidateIp + " for 15 minutes";
                banBtn.addEventListener("click", function () {
                    executeBanAction(candidateIp, 900, "ui_finding_" + String(item.detector || "threat"));
                });
                var unbanBtn = el("button", "btn btn-default btn-xs", "Unblock");
                unbanBtn.type = "button";
                unbanBtn.title = "Unblock " + candidateIp;
                unbanBtn.addEventListener("click", function () {
                    executeUnbanAction(candidateIp);
                });
                ctrlTd.appendChild(banBtn);
                ctrlTd.appendChild(unbanBtn);
            }
            if (item.id !== undefined) {
                var marked = item.false_alarm === true;
                var faBtn = el("button", "btn btn-default btn-xs karamazov-false-alarm",
                    marked ? "Not a false alarm" : "False alarm");
                faBtn.type = "button";
                faBtn.setAttribute("aria-pressed", marked ? "true" : "false");
                faBtn.title = "Tell Karamazov this finding was wrong. The same check stays quiet for this device and destination for a week, unless it grows to more than twice its size. Mark it again after that and it stays quiet for a month.";
                faBtn.addEventListener("click", function () {
                    markFalseAlarm(item, !marked).then(function (res) {
                        if (res && res.ok) {
                            item.false_alarm = !marked;
                            item.confirmed = item.confirmed === true && marked;
                            tr.parentNode && tr.parentNode.replaceChild(buildThreatRow(item, true), tr);
                        }
                    });
                });
                ctrlTd.appendChild(faBtn);
                var real = item.confirmed === true;
                var realBtn = el("button", "btn btn-default btn-xs karamazov-confirm", real ? "Not confirmed" : "Real attack");
                realBtn.type = "button";
                realBtn.setAttribute("aria-pressed", real ? "true" : "false");
                realBtn.title = "Tell Karamazov this was a real attack. Similar behaviour is then reported earlier. This does not block anything.";
                realBtn.addEventListener("click", function () {
                    confirmAttack(item, !real).then(function (res) {
                        if (res && res.ok) {
                            item.confirmed = !real;
                            item.false_alarm = item.false_alarm === true && real;
                            tr.parentNode && tr.parentNode.replaceChild(buildThreatRow(item, true), tr);
                        }
                    });
                });
                ctrlTd.appendChild(realBtn);
            }
            if (!ctrlTd.firstChild) {
                ctrlTd.textContent = "-";
            }
            tr.appendChild(ctrlTd);
        }
        if (item.false_alarm === true) {
            tr.classList.add("karamazov-false-alarm-row");
        }
        return tr;
    }

    /** What a false-alarm mark just did, in one or two sentences. */
    function falseAlarmText(res, id) {
        var text = "Marked finding " + String(id) + " as a false alarm.";
        if (res.silence) {
            text += " Quiet until " + formatUtcTimestamp(res.silence.until) + ": " + silencedWhat(res.silence) + ".";
        }
        (Array.isArray(res.learned) ? res.learned : []).forEach(function (s) {
            text += " Learned from " + String(s.devices) + " devices: " + silencedWhat(s) + " is quiet too.";
        });
        return text + " Undo it under Silenced.";
    }

    function silencedWhat(s) {
        var what = String(s.behaviour || s.detector).replace(/_/g, " ");
        var port = s.port ? " port " + String(s.port) : "";
        if (s.kind === "destination") {
            return what + " to " + String(s.destination) + port + ", from any device";
        }
        if (s.kind === "zone") {
            return what + port + " in zone " + String(s.zone || "-") + ", device model only";
        }
        return what + " of " + String(s.device) + (s.destination ? " to " + String(s.destination) + port : port ? "," + port : "");
    }

    function silencedLimit(s) {
        if (!(Number(s.largest) > 0)) {
            return "-";
        }
        if (s.size_of === "bytes_out") {
            return (Number(s.largest) / 1e6).toFixed(1) + " MB";
        }
        if (s.size_of === "level") {
            return "strength " + String(Math.round(Number(s.largest) * 10) / 10);
        }
        return String(Math.round(Number(s.largest) * 10) / 10) + " " + String(s.size_of || "").replace(/_/g, " ");
    }

    /** The "Silenced" list. An answer that is no longer the newest is dropped. */
    var silencedAsk = 0;
    var afterUndo = function () {};  // the findings page shows its rows again
    function loadSilenced() {
        var tbody = document.getElementById("karamazov-silenced-tbody");
        if (!tbody) {
            return Promise.resolve();
        }
        var ask = silencedAsk += 1;
        function note(text) {
            var tr = document.createElement("tr");
            var td = el("td", "text-muted", text);
            td.setAttribute("colspan", "5");
            tr.appendChild(td);
            tbody.replaceChildren(tr);
        }
        return apiGet("/api/karamazov/threats/silenced").then(function (res) {
            if (ask !== silencedAsk) {
                return;
            }
            var items = res && Array.isArray(res.items) ? res.items : [];
            if (!res || !res.ok) {
                note(formatApiError(res, "Could not load the list."));
                return;
            }
            if (!items.length) {
                note("Nothing is silenced.");
                return;
            }
            tbody.replaceChildren.apply(tbody, items.map(function (s) {
                var tr = document.createElement("tr");
                var whatTd = el("td", "", silencedWhat(s));
                whatTd.appendChild(el("div", "text-muted", s.kind === "mark" ? String(s.summary || "")
                    : "Learned from marks on " + String(s.devices) + " devices"));
                tr.appendChild(whatTd);
                tr.appendChild(el("td", "karamazov-mono", formatUtcTimestamp(s.until)));
                tr.appendChild(el("td", "", silencedLimit(s)));
                tr.appendChild(el("td", "karamazov-num", s.kind === "mark" ? "-" : String(Number(s.hidden) || 0)));
                var td = el("td", "karamazov-actions", "");
                var btn = el("button", "btn btn-default btn-xs", "Undo");
                btn.type = "button";
                btn.setAttribute("aria-label", "Undo: " + silencedWhat(s));
                btn.addEventListener("click", function () {
                    btn.disabled = true;
                    apiPost("/api/karamazov/threats/unsilence", { id: String(s.id) }).then(function (r) {
                        if (r && r.ok) {
                            showBanner("success", "No longer silenced: " + silencedWhat(s) + ".");
                            afterUndo();
                        } else {
                            showBanner("danger", formatApiError(r, "Could not undo it."));
                        }
                        loadSilenced();
                    }).catch(function (err) {
                        btn.disabled = false;
                        showBanner("danger", err.message || "Could not undo it.");
                    });
                });
                td.appendChild(btn);
                tr.appendChild(td);
                return tr;
            }));
        }).catch(function () {
            if (ask === silencedAsk) {
                note("Could not load the list.");
            }
        });
    }

    function markFalseAlarm(item, value) {
        var id = Number(item.id);
        if (!Number.isInteger(id) || id <= 0) {
            return Promise.resolve(null);
        }
        return apiPost("/api/karamazov/threats/falseAlarm", { id: String(id), value: value ? "1" : "0" }).then(function (res) {
            if (res && res.ok) {
                var rb = res.rollback_check && res.rollback_check.rollback;
                if (rb && rb.rollback_triggered) {
                    showBanner("warning", "Marked. Zone " + String(rb.zone || "") + " passed the false-alarm limit, so the previous machine-learning model is active again.");
                } else {
                    showBanner("success", value ? falseAlarmText(res, id) : "Cleared the false-alarm mark on finding " + String(id) + ".");
                }
                loadSilenced();
            } else {
                showBanner("danger", formatApiError(res, "Could not update the finding."));
            }
            return res;
        }).catch(function (err) {
            showBanner("danger", err.message || "False-alarm request failed.");
        });
    }

    function confirmAttack(item, value) {
        var id = Number(item.id);
        if (!Number.isInteger(id) || id <= 0) {
            return Promise.resolve(null);
        }
        return apiPost("/api/karamazov/threats/confirm", { id: String(id), value: value ? "1" : "0" }).then(function (res) {
            if (res && res.ok) {
                showBanner("success", value ? "Finding " + String(id) + " is confirmed as a real attack. Similar behaviour is reported earlier from now on."
                    : "Finding " + String(id) + " is no longer confirmed.");
            } else {
                showBanner("danger", formatApiError(res, "Could not update the finding."));
            }
            return res;
        }).catch(function (err) {
            showBanner("danger", err.message || "The request failed.");
        });
    }

    function durationText(seconds) {
        var units = [[86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]];
        for (var i = 0; i < units.length; i += 1) {
            if (seconds >= units[i][0] && seconds % units[i][0] === 0) {
                var n = seconds / units[i][0];
                return String(n) + " " + units[i][1] + (n === 1 ? "" : "s");
            }
        }
        return String(seconds) + " seconds";
    }

    function executeBanAction(ip, ttl, reason) {
        if (!isValidIpOrCidr(ip)) {
            showBanner("danger", BAN_ERRORS.invalid_target);
            return Promise.resolve(null);
        }
        var ttlNum = Number(ttl) || 900;
        if (ttlNum < 60 || ttlNum > 2592000) {
            showBanner("danger", "Block for 1 minute to 30 days.");
            return Promise.resolve(null);
        }
        var cleanReason = String(reason || "manual_ui").trim() || "manual_ui";
        if (cleanReason.charAt(0) === "-") {
            cleanReason = "manual_ui";
        }
        return apiPost("/api/karamazov/threats/ban", {
            ip: ip.trim(),
            ttl: String(ttlNum),
            reason: cleanReason
        }).then(function (res) {
            if (res && res.ok) {
                showBanner("success", "Blocked " + ip.trim() + " for " + durationText(ttlNum) + ".");
            } else {
                showBanner("danger", (res && (BAN_ERRORS[res.status] || res.error || res.status)) || "The address was not blocked.");
            }
            return res;
        }).catch(function (err) {
            showBanner("danger", err.message || "Ban request failed.");
        });
    }

    function executeUnbanAction(ip) {
        if (!isValidIpOrCidr(ip)) {
            showBanner("danger", BAN_ERRORS.invalid_target);
            return Promise.resolve(null);
        }
        return apiPost("/api/karamazov/threats/unban", { ip: ip.trim() }).then(function (res) {
            if (res && res.ok) {
                showBanner("success", ip.trim() + " is not blocked any more.");
            } else {
                showBanner("danger", (res && (BAN_ERRORS[res.status] || res.error || res.status)) || "The address could not be unblocked.");
            }
            return res;
        }).catch(function (err) {
            showBanner("danger", err.message || "Unban request failed.");
        });
    }

    var HEALTH_LABELS = {
        ok: ["label label-success", "OK"],
        info: ["label label-info", "Note"],
        warn: ["label label-warning", "Check"],
        fail: ["label label-danger", "Problem"]
    };

    function renderHealth(res) {
        var list = document.getElementById("karamazov-health-list");
        var summary = document.getElementById("karamazov-health-summary");
        if (!list) {
            return;
        }
        while (list.firstChild) {
            list.removeChild(list.firstChild);
        }
        var checks = (res && Array.isArray(res.checks)) ? res.checks : [];
        if (!checks.length) {
            list.appendChild(el("li", "text-muted", (res && res.error) || "The setup check is not available."));
            if (summary) {
                summary.textContent = "";
            }
            return;
        }
        // Problems first, then things to check, notes, and what is fine.
        var order = { fail: 0, warn: 1, info: 2, ok: 3 };
        checks = checks.slice().sort(function (a, b) {
            return (order[a.status] === undefined ? 9 : order[a.status]) - (order[b.status] === undefined ? 9 : order[b.status]);
        });
        checks.forEach(function (c) {
            var li = document.createElement("li");
            var lab = HEALTH_LABELS[c.status] || ["label label-default", String(c.status || "")];
            li.appendChild(el("span", lab[0], lab[1]));
            var body = el("div", "karamazov-health-body");
            body.appendChild(el("strong", "", String(c.title || "")));
            body.appendChild(document.createTextNode(" " + String(c.detail || "")));
            if (c.fix && c.status !== "ok") {
                body.appendChild(el("span", "karamazov-health-fix", String(c.fix)));
            }
            li.appendChild(body);
            list.appendChild(li);
        });
        if (summary && res.summary) {
            var parts = [];
            if (res.summary.fail) { parts.push(res.summary.fail + " problem(s)"); }
            if (res.summary.warn) { parts.push(res.summary.warn + " to check"); }
            summary.textContent = parts.length ? parts.join(", ") : "All good";
        }
    }

    function loadHealth() {
        var again = document.getElementById("btn-health-refresh");
        if (again) {
            again.disabled = true;
        }
        return apiGet("/api/karamazov/service/health").then(renderHealth, function () {
            renderHealth({ error: "Could not run the setup check." });
        }).then(function () {
            if (again) {
                again.disabled = false;
            }
        });
    }

    function initDashboardPage() {
        loadForm("frm_general");
        loadHealth();
        var healthBtn = document.getElementById("btn-health-refresh");
        if (healthBtn) {
            healthBtn.addEventListener("click", loadHealth);
        }

        initTrainingData();

        // One row per daemon, created once and updated in place, so a poll never
        // destroys the button the user is focused on or about to click.
        var serviceRows = {};

        function serviceState(info) {
            if (info.running) {
                return "running";
            }
            // enabled === false: switched off in settings, so "not running" is expected, not a fault.
            return info.enabled === false ? "disabled" : "stopped";
        }

        function runServiceAction(svcName, act) {
            var ep = SERVICE_ENDPOINTS[act];
            if (!ep) {
                return;
            }
            if (act === "stop" && !root.confirm("Stop " + svcName + "? It stays stopped until you start it or click Apply.")) {
                return;
            }
            showBanner("info", svcName + " " + act + ": working...");
            apiPost(ep, { service: svcName }).then(function (res) {
                showBanner(res && res.result === "ok" ? "success" : "danger", res && res.result === "ok" ? (svcName + " " + act + ": ok") : formatApiError(res, svcName + " " + act + " failed."));
                refreshDashboard();
            }).catch(function (err) {
                showBanner("danger", err && err.message ? err.message : (svcName + " " + act + " failed."));
            });
        }

        function buildServiceActions(actTd, name, state) {
            var actions = state === "running"
                ? [["restart", "Restart", "btn-default"], ["stop", "Stop", "btn-default karamazov-stop"]]
                : (state === "disabled" ? [] : [["start", "Start", "btn-primary"]]);
            var nodes = [];
            if (!actions.length) {
                nodes.push(el("span", "text-muted small", "Enable it in settings"));
            }
            actions.forEach(function (pair) {
                var btn = el("button", "btn btn-sm " + pair[2], pair[1]);
                btn.type = "button";
                btn.setAttribute("data-karamazov-row-action", pair[0]);
                btn.setAttribute("aria-label", pair[1] + " " + name);
                btn.addEventListener("click", function () {
                    runServiceAction(name, pair[0]);
                });
                nodes.push(btn);
            });
            actTd.replaceChildren.apply(actTd, nodes);
        }

        function renderServices(data) {
            var tbody = document.getElementById("karamazov-service-cards");
            if (!tbody) {
                return;
            }
            var services = (data && data.services) || {};
            if (!Object.keys(services).length) {
                throw new Error("no service states in the answer");
            }
            var placeholder = tbody.querySelector("tr:not([data-karamazov-service])");
            if (placeholder) {
                tbody.removeChild(placeholder);
            }
            for (var i = 0; i < DAEMON_ORDER.length; i += 1) {
                var name = DAEMON_ORDER[i];
                var info = services[name] || {};
                var state = serviceState(info);
                var row = serviceRows[name];
                if (!row) {
                    var tr = document.createElement("tr");
                    tr.setAttribute("data-karamazov-service", name);
                    tr.appendChild(el("td", "", name));
                    tr.appendChild(el("td", "text-muted", DAEMON_ROLES[name] || ""));
                    var stateTd = document.createElement("td");
                    var label = el("span", "label label-default", "");
                    stateTd.appendChild(label);
                    tr.appendChild(stateTd);
                    var pidTd = el("td", "", "-");
                    tr.appendChild(pidTd);
                    var actTd = document.createElement("td");
                    actTd.className = "karamazov-actions";
                    tr.appendChild(actTd);
                    tbody.appendChild(tr);
                    row = serviceRows[name] = { tr: tr, label: label, pid: pidTd, actions: actTd, state: null };
                }
                var pidText = info.pid ? String(info.pid) : "-";
                if (row.pid.textContent !== pidText) {
                    row.pid.textContent = pidText;
                }
                if (row.state !== state) {
                    // Only a real change rebuilds the buttons. If focus was inside this
                    // cell, keep it in the cell (first new button) instead of losing it to <body>.
                    var hadFocus = row.actions.contains(document.activeElement);
                    row.label.className = state === "running" ? "label label-success" : (state === "disabled" ? "label label-default" : "label label-danger");
                    row.label.textContent = state === "running" ? "Running" : (state === "disabled" ? "Off (disabled)" : "Stopped");
                    buildServiceActions(row.actions, name, state);
                    row.state = state;
                    if (hadFocus) {
                        var next = row.actions.querySelector("button");
                        if (next) {
                            next.focus();
                        }
                    }
                }
            }
            markUpdated();
        }

        function markUpdated() {
            var node = document.getElementById("karamazov-last-updated");
            if (node) {
                node.textContent = "Updated " + new Date().toLocaleTimeString() + (updatesPaused ? " (updates paused)" : "");
            }
        }

        function markUnavailable(ids) {
            ids.forEach(function (id) {
                var node = document.getElementById(id);
                if (node) {
                    node.textContent = "n/a";
                }
            });
            var stamp = document.getElementById("karamazov-last-updated");
            if (stamp) {
                stamp.textContent = "Could not reach the firewall API. Retrying.";
            }
        }

        function renderZones(data) {
            var tbody = document.getElementById("karamazov-zone-cards");
            if (!tbody) {
                return;
            }
            var rows = [];
            var zones = (data && Array.isArray(data.rows)) ? data.rows : [];
            zones.forEach(function (zone) {
                var on = String(zone.enabled) === "1";
                var tr = document.createElement("tr");
                tr.appendChild(el("td", "", String(zone.name || "")));
                tr.appendChild(el("td", on ? "" : "text-muted", on ? String(zone.mode || "") : "off"));
                tr.appendChild(el("td", "text-muted", String(zone.interfaces || "")));
                rows.push(tr);
            });
            var fallback = document.createElement("tr");
            fallback.appendChild(el("td", "", "UNZONED"));
            fallback.appendChild(el("td", "text-muted", "see Inspection"));
            fallback.appendChild(el("td", "text-muted", zones.length ? "every other interface" : "all traffic (no zones defined yet)"));
            rows.push(fallback);
            tbody.replaceChildren.apply(tbody, rows);
        }

        function renderSummary(data) {
            if (!data || data.ok === false) {
                throw new Error("no summary in the answer");
            }
            var mapping = {
                "stat-total-findings": data && data.total_findings,
                "stat-high-severity": data && data.high_severity,
                "stat-blocked-actions": data && data.blocked_actions,
                "stat-active-feeds": data && data.feeds && data.feeds.active_feed_count
            };
            Object.keys(mapping).forEach(function (id) {
                var node = document.getElementById(id);
                if (node) {
                    node.textContent = String(Number(mapping[id]) || 0);
                }
            });
            // In Monitor mode nothing is blocked; show what Enforce mode would have blocked.
            var would = document.getElementById("stat-would-block");
            if (would) {
                var n = Number(data && data.would_block) || 0;
                would.textContent = n ? (String(n) + " would have been blocked in Enforce mode") : "";
                would.classList.toggle("hidden", !n);
            }
        }

        function refreshDashboard() {
            if (document.visibilityState === "hidden") {
                return;
            }
            apiGet("/api/karamazov/service/status").then(renderServices).catch(function () {
                markUnavailable([]);
            });
            apiGet("/api/karamazov/threats/summary").then(renderSummary).catch(function () {
                markUnavailable(["stat-total-findings", "stat-high-severity", "stat-blocked-actions", "stat-active-feeds"]);
            });
        }

        refreshDashboard();
        apiGet("/api/karamazov/settings/searchZones", { rowCount: "-1", current: "1" }).then(renderZones).catch(function () {});

        var pollTimer = root.setInterval(refreshDashboard, POLL_INTERVAL_MS);
        var updatesPaused = false;
        var pauseBtn = document.getElementById("btn-dashboard-pause");
        if (pauseBtn) {
            pauseBtn.addEventListener("click", function () {
                updatesPaused = !updatesPaused;
                pauseBtn.setAttribute("aria-pressed", updatesPaused ? "true" : "false");
                pauseBtn.textContent = updatesPaused ? "Resume updates" : "Pause updates";
                if (updatesPaused) {
                    root.clearInterval(pollTimer);
                    pollTimer = null;
                    if (stream) {
                        stream.pause();
                    }
                    var stamp = document.getElementById("karamazov-last-updated");
                    if (stamp) {
                        stamp.textContent = "Updates paused";
                    }
                } else {
                    refreshDashboard();
                    pollTimer = root.setInterval(refreshDashboard, POLL_INTERVAL_MS);
                    if (stream) {
                        stream.resume();
                    }
                }
            });
        }
        document.addEventListener("visibilitychange", function () {
            if (document.visibilityState === "visible" && !updatesPaused) {
                refreshDashboard();
            }
        });

        var svcButtons = document.querySelectorAll("[data-karamazov-svc-action]");
        for (var i = 0; i < svcButtons.length; i += 1) {
            svcButtons[i].addEventListener("click", function (ev) {
                var action = ev.currentTarget.getAttribute("data-karamazov-svc-action");
                if (action === "reconfigure") {
                    saveAndApply("frm_general", function () { refreshDashboard(); loadHealth(); });
                    return;
                }
                if (action === "stop" && !root.confirm("Stop all Karamazov daemons? Inspection pauses until you start them again.")) {
                    return;
                }
                if (action === "start" || action === "stop" || action === "restart") {
                    showBanner("info", "All services: " + action + ", working...");
                    apiPost(SERVICE_ENDPOINTS[action], { service: "all" }).then(function (res) {
                        showBanner(res && res.result === "ok" ? "success" : "danger", res && res.result === "ok" ? ("All services: " + action + " done.") : formatApiError(res, "Service " + action + " failed."));
                        refreshDashboard();
                    }).catch(function (err) {
                        showBanner("danger", err && err.message ? err.message : ("Service " + action + " failed."));
                    });
                }
            });
        }

        var saveGenBtn = document.getElementById("btn-save-general");
        if (saveGenBtn) {
            saveGenBtn.addEventListener("click", function () {
                saveForm("frm_general");
            });
        }
        var applyGenBtn = document.getElementById("btn-apply-general");
        if (applyGenBtn) {
            applyGenBtn.addEventListener("click", function () {
                saveAndApply("frm_general", function () { refreshDashboard(); loadHealth(); });
            });
        }
        var testNotifyBtn = document.getElementById("btn-test-notify");
        if (testNotifyBtn) {
            testNotifyBtn.addEventListener("click", function () {
                showBanner("info", "Sending a test message...");
                apiPost("/api/karamazov/service/testNotify", {}).then(function (res) {
                    showBanner(res && res.ok ? "success" : "danger", res && res.ok ? "The test message was sent."
                        : "The test message was not sent. " + formatApiError(res, ""));
                }).catch(function (err) {
                    showBanner("danger", err.message || "The test message was not sent.");
                });
            });
        }

        // Show the most recent findings straight away, then stream only what is newer.
        // Starting the stream at 0 would replay the whole history row by row.
        var streamBody = document.getElementById("karamazov-dashboard-stream-body");
        var stream = null;
        var unloading = false;
        function startDashboardStream(fromId) {
            if (stream || unloading) {
                return;
            }
            stream = createThreatStream({
                sinceId: fromId,
                onItem: function (item) {
                    prependCappedRow(streamBody, buildThreatRow(item, false), DASHBOARD_PREVIEW_ROWS);
                }
            });
            if (updatesPaused) {
                stream.pause();
            }
        }
        apiGet("/api/karamazov/threats/query", { limit: String(DASHBOARD_PREVIEW_ROWS), offset: "0" }).then(function (res) {
            if (!res || res.ok === false) {
                throw new Error("no findings in the answer");
            }
            var items = Array.isArray(res.items) ? res.items : [];
            // The query returns newest first; prepend oldest first so the newest ends on top.
            for (var i = Math.min(items.length, DASHBOARD_PREVIEW_ROWS) - 1; i >= 0; i -= 1) {
                prependCappedRow(streamBody, buildThreatRow(items[i], false), DASHBOARD_PREVIEW_ROWS);
            }
            startDashboardStream(Number(res && res.max_id) || 0);
        }).catch(function () {
            var empty = streamBody && streamBody.querySelector("tr.karamazov-empty-row");
            if (empty) {
                (empty.querySelector("td") || empty).textContent = "The findings could not be read. Reload the page to try again.";
            }
            // No preview; the stream still starts at the newest record (server side, since_id=0).
            startDashboardStream(0);
        });
        root.addEventListener("beforeunload", function () {
            unloading = true;
            root.clearInterval(pollTimer);
            if (stream) {
                stream.close();
            }
        });
    }

    function fillDetectorFilter() {
        var sel = document.getElementById("filter-detector");
        if (!sel) {
            return;
        }
        Object.keys(DETECTOR_LABELS).forEach(function (name) {
            var opt = document.createElement("option");
            opt.value = name;
            opt.textContent = DETECTOR_LABELS[name];
            sel.appendChild(opt);
        });
    }

    function fillZoneFilter() {
        var sel = document.getElementById("filter-zone");
        if (!sel) {
            return;
        }
        apiGet("/api/karamazov/settings/searchZones", { rowCount: "-1", current: "1" }).then(function (data) {
            var zones = (data && Array.isArray(data.rows)) ? data.rows : [];
            zones.forEach(function (zone) {
                var name = String(zone.name || "").toUpperCase();
                if (!/^[A-Z][A-Z0-9_]{0,15}$/.test(name)) {
                    return;
                }
                var opt = document.createElement("option");
                opt.value = name;
                opt.textContent = name;
                sel.appendChild(opt);
            });
        }).catch(function () {});
    }

    function initThreatsPage() {
        loadSilenced();
        fillZoneFilter();
        fillDetectorFilter();
        var currentOffset = 0;
        var tbody = document.getElementById("karamazov-threats-tbody");
        var pageInfo = document.getElementById("threat-page-info");
        var newNote = document.getElementById("threat-new-note");
        var seenIds = new Set();
        // Each query gets a number; a reply that is not for the latest query is dropped, so a
        // slow earlier search can never replace the results of a newer one.
        var querySeq = 0;
        // What the table shows: the filters and offset of the query that filled it.
        var shown = { filtered: false, offset: 0, count: 0, total: null };
        var pendingNew = 0;
        var stream = null;

        function readFilters() {
            var zone = (document.getElementById("filter-zone") || {}).value || "";
            var detector = ((document.getElementById("filter-detector") || {}).value || "").trim();
            var search = ((document.getElementById("filter-search") || {}).value || "").trim();
            var limit = Number((document.getElementById("filter-limit") || {}).value) || 100;
            return {
                zone: zone,
                detector: detector.charAt(0) === "-" ? "" : detector,
                search: search.charAt(0) === "-" ? "" : search,
                limit: String(Math.max(1, Math.min(200, limit))),
                offset: String(Math.max(0, currentOffset))
            };
        }

        function renderPageInfo() {
            if (!pageInfo) {
                return;
            }
            if (!shown.count) {
                pageInfo.textContent = "No results";
                return;
            }
            var range = "Showing " + String(shown.offset + 1) + " to " + String(shown.offset + shown.count);
            pageInfo.textContent = shown.total === null ? range : (range + " of " + String(shown.total));
        }

        function renderNewNote() {
            if (!newNote) {
                return;
            }
            if (pendingNew > 0) {
                newNote.textContent = String(pendingNew) + (pendingNew === 1 ? " new finding" : " new findings") + " since this view. Search again to include them.";
                newNote.classList.remove("hidden");
            } else {
                newNote.textContent = "";
                newNote.classList.add("hidden");
            }
        }

        function queryFailed(message) {
            showBanner("danger", message);
            var empty = tbody && tbody.querySelector("tr.karamazov-empty-row");
            if (empty) {
                (empty.querySelector("td") || empty).textContent = "The findings could not be read. Search again to retry.";
            }
        }

        function runQuery() {
            var params = readFilters();
            var seq = ++querySeq;
            var offsetAtRequest = currentOffset;
            var filtered = Boolean(params.zone || params.detector || params.search);
            apiGet("/api/karamazov/threats/query", params).then(function (res) {
                if (seq !== querySeq) {
                    return;  // a newer query was started; its reply decides what is shown
                }
                if (!res || res.ok === false) {
                    queryFailed(formatApiError(res, "Threat query failed."));
                    return;
                }
                var items = Array.isArray(res.items) ? res.items : [];
                seenIds.clear();
                var rows = [];
                for (var i = 0; i < items.length && i < MAX_STREAM_ROWS; i += 1) {
                    if (items[i].id !== undefined) {
                        trackSeenId(seenIds, items[i].id, MAX_SEEN_IDS);
                    }
                    rows.push(buildThreatRow(items[i], true));
                }
                if (!rows.length) {
                    var emptyRow = document.createElement("tr");
                    emptyRow.className = "karamazov-empty-row";
                    var emptyCell = el("td", "text-muted", "No findings match. Clear the filters or wait for new detections.");
                    emptyCell.colSpan = 12;
                    emptyRow.appendChild(emptyCell);
                    rows.push(emptyRow);
                }
                if (tbody) {
                    tbody.replaceChildren.apply(tbody, rows);
                }
                shown = {
                    filtered: filtered,
                    offset: offsetAtRequest,
                    count: Math.min(items.length, MAX_STREAM_ROWS),
                    total: (res.total === null || res.total === undefined) ? null : (Number(res.total) || 0)
                };
                pendingNew = 0;
                renderPageInfo();
                renderNewNote();
                var nextBtn = document.getElementById("btn-threat-next");
                if (nextBtn) {
                    nextBtn.disabled = res.has_more === false;
                }
                var prevBtn = document.getElementById("btn-threat-prev");
                if (prevBtn) {
                    prevBtn.disabled = offsetAtRequest <= 0;
                }
                if (!stream) {
                    startStream(Number(res.max_id) || 0);
                }
            }).catch(function (err) {
                if (seq === querySeq) {
                    queryFailed(err.message || "Threat query error.");
                }
            });
        }

        function onLiveItem(item) {
            if (item.id !== undefined && trackSeenId(seenIds, item.id, MAX_SEEN_IDS)) {
                return;
            }
            // Live rows only go straight into the unfiltered first page. Under a filter or on a
            // later page they would not match what the count says, so they are counted instead.
            // The same goes while somebody is about to click: a new row would push another address under the pointer.
            if (shown.filtered || shown.offset > 0 || tbody.querySelector("button:hover") || tbody.contains(document.activeElement)) {
                pendingNew += 1;
                renderNewNote();
                return;
            }
            prependCappedRow(tbody, buildThreatRow(item, true), MAX_STREAM_ROWS);
            shown.count = Math.min(shown.count + 1, MAX_STREAM_ROWS);
            if (shown.total !== null) {
                shown.total += 1;
            }
            renderPageInfo();
        }

        function startStream(fromId) {
            stream = createThreatStream({ sinceId: fromId, onItem: onLiveItem });
            var toggleBtn = document.getElementById("btn-sse-toggle");
            if (toggleBtn) {
                toggleBtn.addEventListener("click", function () {
                    if (stream.isPaused()) {
                        stream.resume();
                        toggleBtn.textContent = "Pause live updates";
                    } else {
                        stream.pause();
                        toggleBtn.textContent = "Resume live updates";
                    }
                });
            }
        }

        afterUndo = runQuery;
        runQuery();

        var filters = document.getElementById("frm-threat-filters");
        if (filters) {
            filters.addEventListener("submit", function (ev) {  // Enter in the search field
                ev.preventDefault();
                currentOffset = 0;
                runQuery();
            });
        }
        var searchBtn = document.getElementById("btn-threat-search");
        if (searchBtn) {
            searchBtn.addEventListener("click", function () {
                currentOffset = 0;
                runQuery();
            });
        }
        var prevBtn = document.getElementById("btn-threat-prev");
        if (prevBtn) {
            prevBtn.addEventListener("click", function () {
                var lim = Number((document.getElementById("filter-limit") || {}).value) || 100;
                currentOffset = Math.max(0, currentOffset - lim);
                runQuery();
            });
        }
        var nextBtn = document.getElementById("btn-threat-next");
        if (nextBtn) {
            nextBtn.addEventListener("click", function () {
                var lim = Number((document.getElementById("filter-limit") || {}).value) || 100;
                currentOffset += lim;
                runQuery();
            });
        }

        var banBtn = document.getElementById("btn-manual-ban");
        if (banBtn) {
            banBtn.addEventListener("click", function () {
                var ip = ((document.getElementById("ban-ip") || {}).value || "").trim();
                var ttl = ((document.getElementById("ban-ttl") || {}).value || "900");
                var reason = ((document.getElementById("ban-reason") || {}).value || "manual_ui");
                executeBanAction(ip, ttl, reason);
            });
        }
        var unbanBtn = document.getElementById("btn-manual-unban");
        if (unbanBtn) {
            unbanBtn.addEventListener("click", function () {
                var ip = ((document.getElementById("ban-ip") || {}).value || "").trim();
                executeUnbanAction(ip);
            });
        }

        root.addEventListener("beforeunload", function () {
            if (stream) {
                stream.close();
            }
        });
    }

    function initSimpleFormPage(formId, saveBtnId, applyBtnId) {
        loadForm(formId);
        var saveBtn = document.getElementById(saveBtnId);
        if (saveBtn) {
            saveBtn.addEventListener("click", function () {
                saveForm(formId);
            });
        }
        var applyBtn = document.getElementById(applyBtnId);
        if (applyBtn) {
            applyBtn.addEventListener("click", function () {
                saveAndApply(formId);
            });
        }
    }

    function initInspectionPage() {
        var $ = root.jQuery;
        if ($ && $.fn && typeof $.fn.UIBootgrid === "function") {
            $("#grid-zones").UIBootgrid({
                search: "/api/karamazov/settings/searchZones",
                get: "/api/karamazov/settings/getZone/",
                set: "/api/karamazov/settings/setZone/",
                add: "/api/karamazov/settings/addZone",
                del: "/api/karamazov/settings/delZone/",
                toggle: "/api/karamazov/settings/toggleZone/",
                options: {
                    formatters: {
                        karamazovSafeText: karamazovSafeTextFormatter
                    }
                }
            });
        }
        initSimpleFormPage("frm_inspection", "btn-save-inspection", "btn-apply-inspection");
    }

    function initDpiPage() {
        var $ = root.jQuery;
        if ($ && $.fn && typeof $.fn.UIBootgrid === "function") {
            $("#grid-dpi-rules").UIBootgrid({
                search: "/api/karamazov/settings/searchDpiRules",
                get: "/api/karamazov/settings/getDpiRule/",
                set: "/api/karamazov/settings/setDpiRule/",
                add: "/api/karamazov/settings/addDpiRule",
                del: "/api/karamazov/settings/delDpiRule/",
                toggle: "/api/karamazov/settings/toggleDpiRule/",
                options: {
                    formatters: {
                        karamazovSafeText: karamazovSafeTextFormatter
                    }
                }
            });
        }
        var reconfBtn = document.getElementById("reconfigureAct");
        if ($ && $.fn && typeof $.fn.SimpleActionButton === "function") {
            $("#reconfigureAct").SimpleActionButton();
        } else if (reconfBtn) {
            reconfBtn.addEventListener("click", function () {
                triggerReconfigure();
            });
        }
    }

    function renderYaraValidationResult(containerId, res) {
        var box = document.getElementById(containerId);
        if (!box) {
            return;
        }
        var ok = Boolean(res && res.ok);
        box.className = ok ? "alert alert-success __mt" : "alert alert-danger __mt";
        var parts = [];
        if (ok) {
            var rules = Array.isArray(res.rules) ? res.rules.join(", ") : "";
            parts.push(el("strong", "", "YARA validation passed: "));
            parts.push(document.createTextNode(String(res.rule_count || 0) + " rule(s) verified (" + rules + ")."));
        } else {
            var errs = Array.isArray(res && res.errors) ? res.errors : ["Validation failed."];
            parts.push(el("strong", "", "YARA validation errors: "));
            parts.push(document.createTextNode(errs.join(" | ")));
        }
        box.replaceChildren.apply(box, parts);
    }

    function initAntivirusPage() {
        initSimpleFormPage("frm_antivirus", "btn-save-antivirus", "btn-apply-antivirus");

        var validateYaraBtn = document.getElementById("btn-validate-yara");
        if (validateYaraBtn) {
            validateYaraBtn.addEventListener("click", function () {
                var field = document.getElementById("karamazov.antivirus.customYaraRules");
                var rules = field ? field.value : "";
                apiPost("/api/karamazov/policy/validateYara", { rules: rules }).then(function (res) {
                    renderYaraValidationResult("karamazov-yara-result", res);
                }).catch(function (err) {
                    renderYaraValidationResult("karamazov-yara-result", { ok: false, errors: [err.message] });
                });
            });
        }

        function loadQuarantine() {
            var tbody = document.getElementById("karamazov-quarantine-tbody");
            if (!tbody) {
                return;
            }
            apiGet("/api/karamazov/threats/quarantineList").catch(function () { return null; }).then(function (res) {
                var items = (res && Array.isArray(res.items)) ? res.items : [];
                if (items.length === 0) {
                    var emptyTr = document.createElement("tr");
                    var emptyTd = el("td", "text-muted", !res || res.ok === false ? "The quarantine could not be read." : "Quarantine vault is empty.");
                    emptyTd.colSpan = 8;
                    emptyTr.appendChild(emptyTd);
                    tbody.replaceChildren(emptyTr);
                    return;
                }
                var rows = [];
                for (var i = 0; i < items.length; i += 1) {
                    var item = items[i];
                    var tr = document.createElement("tr");
                    tr.appendChild(el("td", "", item.quarantined_at || "-"));
                    tr.appendChild(el("td", "", item.display_filename || "unnamed"));
                    tr.appendChild(el("td", "", item.stage || "-"));
                    tr.appendChild(el("td", "", item.score !== undefined ? item.score : 0));
                    tr.appendChild(el("td", "", item.size_bytes !== undefined ? item.size_bytes : 0));
                    tr.appendChild(el("td", "", item.reason || "-"));
                    var sha = String(item.sha256 || "");
                    tr.appendChild(el("td", "", sha.slice(0, 16) + "..."));

                    var delTd = document.createElement("td");
                    if (isValidSha256(sha)) {
                        var delBtn = el("button", "btn btn-danger btn-xs", "Delete");
                        delBtn.type = "button";
                        (function (digest) {
                            delBtn.addEventListener("click", function () {
                                apiPost("/api/karamazov/threats/quarantineDelete", { sha256: digest }).then(function (dres) {
                                    showBanner(dres && dres.ok ? "success" : "danger", dres && dres.ok ? "Deleted quarantine entry." : formatApiError(dres, "Delete failed."));
                                    loadQuarantine();
                                }).catch(function (err) {
                                    showBanner("danger", err && err.message ? err.message : "Delete request failed.");
                                });
                            });
                        }(sha));
                        delTd.appendChild(delBtn);
                    } else {
                        delTd.textContent = "-";
                    }
                    tr.appendChild(delTd);
                    rows.push(tr);
                }
                tbody.replaceChildren.apply(tbody, rows);
            }).catch(function () {
                showBanner("danger", "Failed to load quarantine vault metadata.");
            });
        }

        loadQuarantine();

        var refreshBtn = document.getElementById("btn-quarantine-refresh");
        if (refreshBtn) {
            refreshBtn.addEventListener("click", loadQuarantine);
        }

        var purgeBtn = document.getElementById("btn-quarantine-purge");
        if (purgeBtn) {
            purgeBtn.addEventListener("click", function () {
                if (!root.confirm("Delete every quarantined file? This cannot be undone.")) {
                    return;
                }
                apiPost("/api/karamazov/threats/quarantinePurge", {}).then(function (res) {
                    showBanner(res && res.ok ? "success" : "danger", res && res.ok ? ("Purged " + String(res.removed || 0) + " item(s).") : formatApiError(res, "Purge failed."));
                    loadQuarantine();
                }).catch(function (err) {
                    showBanner("danger", err && err.message ? err.message : "Purge request failed.");
                });
            });
        }
    }

    /**
     * Shared training data: the next report as it is sent, deletion, and an invitation code.
     */
    function initTrainingData() {
        var report = document.getElementById("karamazov-training-report");
        var note = document.getElementById("karamazov-training-note");
        var code = document.getElementById("karamazov-training-code");
        if (!report || !note || !code) {
            return;
        }
        function on(id, ask) {
            var btn = document.getElementById(id);
            btn.addEventListener("click", function () {
                var work = ask();
                if (!work) {
                    return;
                }
                btn.disabled = true;
                work.catch(function (err) {
                    showBanner("danger", err && err.message ? err.message : "The request failed.");
                }).then(function () {
                    btn.disabled = false;
                });
            });
        }
        on("btn-training-preview", function () {
            return apiGet("/api/karamazov/training/preview").then(function (res) {
                report.classList.toggle("hidden", !res.report);
                if (!res.ok) {
                    note.textContent = formatApiError(res, "The report could not be read.");
                    return;
                }
                report.textContent = res.report ? JSON.stringify(res.report, null, 2) : "";
                note.textContent = (!res.report ? "Nothing has been collected. The first rows come after a day of learning." :
                    res.ready ? "This report is sent next." :
                        "This is what the oldest day would send now. It waits about " + String(res.days_left) + " more days for your marks.") +
                    (res.router ? " With it go the random number of this firewall, " + String(res.router) + ", and a secret that proves later messages come from it." : "") +
                    (res.server ? "" : " This version has no server for training data, so nothing leaves the firewall.");
            });
        });
        on("btn-training-delete", function () {
            if (!root.confirm("Delete all training data here and on the server? An invitation is given up too.")) {
                return null;
            }
            return apiPost("/api/karamazov/training/delete", {}).then(function (res) {
                report.classList.add("hidden");
                showBanner(res.ok ? "success" : "danger", res.ok ? "Your training data was deleted. The server finishes within two days." :
                    formatApiError(res, "Deletion failed."));
            });
        });
        on("btn-training-join", function () {
            return apiPost("/api/karamazov/training/join", { code: code.value.trim() }).then(function (res) {
                showBanner(res.ok ? "success" : "danger", res.ok ? "The invitation was accepted." : formatApiError(res, "The code was not accepted."));
            });
        });
    }

    function initSnapshots() {
        var select = document.getElementById("snapshot-select");
        var create = document.getElementById("btn-snapshot-create");
        var refresh = document.getElementById("btn-snapshot-refresh");
        var restore = document.getElementById("btn-snapshot-restore");
        var status = document.getElementById("snapshot-status");
        var files = document.getElementById("snapshot-files");
        var entries = new Map();

        function validId(id) {
            return typeof id === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)
                && !id.includes("..");
        }

        function updateControls(busy) {
            var selected = entries.get(select.value);
            create.disabled = refresh.disabled = busy;
            select.disabled = busy || !entries.size;
            restore.disabled = busy || !selected;
            files.textContent = selected ? selected.join(", ") : "";
        }

        function notice(message, error) {
            status.className = error ? "text-danger" : "text-muted";
            status.textContent = message;
        }

        async function loadSnapshots(created) {
            entries.clear();
            select.replaceChildren();
            updateControls(true);
            notice("Loading snapshots...");
            var prefix = created ? "Created " + created + ". " : "";
            try {
                var res = await apiPost("/api/karamazov/policy/listSnapshots", {});
                if (res.ok !== true || !Array.isArray(res.snapshots)) {
                    throw new Error(formatApiError(res, "Cannot load snapshots."));
                }
                res.snapshots.slice(0, 20).forEach(function (item) {
                    if (!item || !validId(item.snapshot_id) || !Array.isArray(item.files)
                        || !item.files.length || !item.files.every(function (f) { return typeof f === "string"; })
                        || entries.has(item.snapshot_id)) {
                        return;
                    }
                    var option = document.createElement("option");
                    option.value = item.snapshot_id;
                    option.textContent = String(item.created_at_utc || "") + "  |  " + item.snapshot_id;
                    entries.set(item.snapshot_id, item.files);
                    select.appendChild(option);
                });
                if (entries.size) {
                    select.value = entries.has(created) ? created : entries.keys().next().value;
                }
                notice(prefix + (entries.size ? entries.size + " of 20 snapshots saved." : "No usable snapshots."));
            } catch (err) {
                notice(prefix + err.message, true);
            } finally {
                updateControls(false);
            }
        }

        select.addEventListener("change", function () { updateControls(false); });
        refresh.addEventListener("click", function () { loadSnapshots(); });
        create.addEventListener("click", async function () {
            updateControls(true);
            notice("Saving files...");
            try {
                var res = await apiPost("/api/karamazov/policy/snapshot", {});
                if (res.ok !== true || !validId(res.snapshot_id)) {
                    throw new Error(formatApiError(res, "Could not confirm snapshot creation."));
                }
                await loadSnapshots(res.snapshot_id);
            } catch (err) {
                notice(err.message, true);
                updateControls(false);
            }
        });
        restore.addEventListener("click", async function () {
            var id = select.value;
            if (!entries.has(id) || !root.confirm("Restore " + id + "?\n\nReplace " +
                entries.get(id).join(", ") + ". Running services and config.xml will stay unchanged.")) {
                return;
            }
            updateControls(true);
            notice("Verifying and restoring files...");
            try {
                var res = await apiPost("/api/karamazov/policy/rollback", { snapshot_id: id });
                if (res.ok !== true || res.snapshot_id !== id || !Array.isArray(res.restored_files)
                    || !res.restored_files.length) {
                    throw new Error(formatApiError(res, "Could not confirm restore. Check files before retrying."));
                }
                notice("Restored " + res.restored_files.length + " files from " + id +
                    ". Run Self-Test before reloading services.");
            } catch (err) {
                notice(err.message, true);
            } finally {
                updateControls(false);
            }
        });
        loadSnapshots();
    }

    var FEED_STATES = {
        updated: ["label label-success", "Updated"],
        stale_cached: ["label label-warning", "Last good copy"],
        failed: ["label label-danger", "Failed"],
        provided_by_opnsense_ids: ["label label-default", "Loaded by OPNsense IDS"],
        not_used: ["label label-default", "Not used"]
    };

    function renderFeedStatus(catalog) {
        var tbody = document.getElementById("karamazov-feed-status");
        if (!tbody) {
            return;
        }
        var rows = [];
        if (!catalog || !catalog.length) {
            var empty = document.createElement("tr");
            empty.className = "karamazov-empty-row";
            var cell = el("td", "text-muted", catalog ? "No feed information yet. Choose Update now." : "Could not load feed status.");
            cell.colSpan = 5;
            empty.appendChild(cell);
            rows.push(empty);
        }
        (catalog || []).forEach(function (f) {
            var tr = document.createElement("tr");
            var nameTd = el("td", "", String(f.name || f.id || ""));
            if (!f.enabled) {
                nameTd.appendChild(el("span", "text-muted small", f.opt_in ? " (optional)" : " (off)"));
            }
            if (f.id) {
                // What "Skip these feeds" in the settings asks for.
                nameTd.appendChild(el("div", "karamazov-mono text-muted small", f.id));
            }
            tr.appendChild(nameTd);
            var state = FEED_STATES[f.status] || ["label label-default", String(f.status || "")];
            var stateTd = document.createElement("td");
            var badge = el("span", state[0], state[1]);
            stateTd.appendChild(badge);
            if (f.error) {
                stateTd.appendChild(el("div", "text-muted small", f.error));
            }
            tr.appendChild(stateTd);
            tr.appendChild(el("td", "karamazov-num", typeof f.entries === "number" ? String(f.entries) : "-"));
            tr.appendChild(el("td", "text-muted", typeof f.fetched_at === "number" && f.fetched_at > 0 ? formatUtcTimestamp(f.fetched_at) : "-"));
            var licTd = document.createElement("td");
            var lic = String(f.license || "");
            if (typeof f.homepage === "string" && /^https:\/\//.test(f.homepage)) {
                var a = el("a", "", lic || "Terms");
                a.href = f.homepage;
                a.target = "_blank";
                a.rel = "noopener noreferrer";
                licTd.appendChild(a);
            } else {
                licTd.textContent = lic;
            }
            tr.appendChild(licTd);
            rows.push(tr);
        });
        tbody.replaceChildren.apply(tbody, rows);
    }

    function initPolicyPage() {
        initSnapshots();
        function loadFeedStatus() {
            apiGet("/api/karamazov/threats/summary").then(function (res) {
                var feeds = (res && res.feeds) || {};
                var fCount = document.getElementById("policy-feed-count");
                var rCount = document.getElementById("policy-rule-count");
                if (fCount) {
                    fCount.textContent = String(Number(feeds.active_feed_count) || 0);
                }
                if (rCount) {
                    rCount.textContent = String(Number(feeds.suricata_rule_count) || 0);
                }
                renderFeedStatus(Array.isArray(feeds.catalog) ? feeds.catalog : []);
            }).catch(function () {
                renderFeedStatus(null);
            });
        }
        loadFeedStatus();

        function runMlRollback(target) {
            showBanner("info", "Restoring the model...");
            apiPost("/api/karamazov/policy/mlRollback", { target: target }).then(function (res) {
                if (!res || res.ok !== true || !["previous", "factory-default"].includes(res.target_used)
                    || !isValidSha256(res.active_sha256)) {
                    showBanner("danger", formatApiError(res, "Could not verify the restored model."));
                    return;
                }
                var fallback = res.target_used !== target;
                showBanner(fallback ? "warning" : "success",
                    (fallback ? "Requested model unavailable. " : "") +
                    "Restored " + res.target_used + ". SHA-256 " + res.active_sha256);
            }).catch(function (err) {
                showBanner("danger", err && err.message ? err.message : "ML rollback request failed.");
            });
        }

        var mlPrevBtn = document.getElementById("btn-ml-rollback-prev");
        if (mlPrevBtn) {
            mlPrevBtn.addEventListener("click", function () { runMlRollback("previous"); });
        }
        var mlDefBtn = document.getElementById("btn-ml-rollback-default");
        if (mlDefBtn) {
            mlDefBtn.addEventListener("click", function () { runMlRollback("factory-default"); });
        }

        var updFeedsBtn = document.getElementById("btn-feeds-update");
        if (updFeedsBtn) {
            updFeedsBtn.addEventListener("click", function () {
                showBanner("info", "Updating threat feeds. This can take a minute...");
                apiPost("/api/karamazov/policy/updateFeeds", {}).then(function (res) {
                    showBanner(res && res.ok ? "success" : "danger", res && res.ok ? "Threat intelligence feeds updated and validated." : formatApiError(res, "Feed update failed."));
                    loadFeedStatus();
                }).catch(function (err) {
                    showBanner("danger", err && err.message ? err.message : "Feed update request failed.");
                });
            });
        }

        var rbFeedsBtn = document.getElementById("btn-feeds-rollback");
        if (rbFeedsBtn) {
            rbFeedsBtn.addEventListener("click", function () {
                showBanner("info", "Going back to the previous lists...");
                apiPost("/api/karamazov/policy/rollbackFeeds", {}).then(function (res) {
                    showBanner(res && res.ok ? "success" : "danger", res && res.ok ? "Threat feeds rolled back to previous verified snapshot." : formatApiError(res, "Feed rollback failed."));
                    loadFeedStatus();
                }).catch(function (err) {
                    showBanner("danger", err && err.message ? err.message : "Feed rollback request failed.");
                });
            });
        }

        var selfTestBtn = document.getElementById("btn-policy-selftest");
        if (selfTestBtn) {
            selfTestBtn.addEventListener("click", function () {
                showBanner("info", "Running the self-tests. This can take a minute...");
                apiPost("/api/karamazov/policy/selfTest", {}).then(function (res) {
                    showBanner(res && res.ok ? "success" : "danger", res && res.ok ? "All Karamazov integrity self-tests passed." : formatApiError(res, "Self-test reported errors."));
                    var tbody = document.getElementById("karamazov-selftest-tbody");
                    if (!tbody) {
                        return;
                    }
                    var checks = (res && res.checks) || {};
                    var rows = [];
                    Object.keys(checks).forEach(function (name) {
                        var item = checks[name] || {};
                        var tr = document.createElement("tr");
                        tr.appendChild(el("td", "", name));
                        var stTd = document.createElement("td");
                        stTd.appendChild(el("span", item.ok ? "label label-success" : "label label-danger", item.ok ? "PASS" : "FAIL"));
                        tr.appendChild(stTd);
                        var detail = (Array.isArray(item.errors) && item.errors.length > 0)
                            ? item.errors.join("; ")
                            : JSON.stringify(item.details || item.verified_sha256 || item.hashes || "OK");
                        tr.appendChild(el("td", "", detail));
                        rows.push(tr);
                    });
                    tbody.replaceChildren.apply(tbody, rows);
                }).catch(function (err) {
                    showBanner("danger", err && err.message ? err.message : "Self-test request failed.");
                });
            });
        }

        var yaraBtn = document.getElementById("btn-policy-validate-yara");
        if (yaraBtn) {
            yaraBtn.addEventListener("click", function () {
                var src = (document.getElementById("txt-policy-yara") || {}).value || "";
                apiPost("/api/karamazov/policy/validateYara", { rules: src }).then(function (res) {
                    renderYaraValidationResult("karamazov-policy-yara-result", res);
                }).catch(function (err) {
                    renderYaraValidationResult("karamazov-policy-yara-result", { ok: false, errors: [err.message] });
                });
            });
        }

        var polBanBtn = document.getElementById("btn-policy-ban");
        if (polBanBtn) {
            polBanBtn.addEventListener("click", function () {
                var ip = ((document.getElementById("policy-ban-ip") || {}).value || "").trim();
                var ttl = ((document.getElementById("policy-ban-ttl") || {}).value || "900");
                var reason = ((document.getElementById("policy-ban-reason") || {}).value || "manual_policy");
                executeBanAction(ip, ttl, reason);
            });
        }
        var polUnbanBtn = document.getElementById("btn-policy-unban");
        if (polUnbanBtn) {
            polUnbanBtn.addEventListener("click", function () {
                var ip = ((document.getElementById("policy-ban-ip") || {}).value || "").trim();
                executeUnbanAction(ip);
            });
        }
    }

    var RULES_LIST_LABELS = {
        ip: "Blocked IP addresses",
        domains: "Blocked domains",
        sha256: "Blocked file hashes",
        rules: "IDS/IPS rules"
    };
    var MAX_IMPORT_BYTES = 4 * 1024 * 1024;

    /**
     * Read a user-picked file as text, refusing anything over the size limit.
     */
    function readFileText(file, maxBytes) {
        return new Promise(function (resolve, reject) {
            if (!file) {
                reject(new Error("No file selected."));
                return;
            }
            if (file.size > maxBytes) {
                reject(new Error("The file is larger than " + Math.round(maxBytes / 1048576) + " MiB."));
                return;
            }
            var reader = new root.FileReader();
            reader.onload = function () { resolve(String(reader.result || "")); };
            reader.onerror = function () { reject(new Error("Could not read the file.")); };
            reader.readAsText(file);
        });
    }

    /**
     * Append lines to a textarea value, skipping lines it already has.
     */
    function appendUniqueLines(current, incoming) {
        var seen = {};
        var base = String(current || "").replace(/\r/g, "");
        base.split("\n").forEach(function (line) { seen[line.trim()] = true; });
        var added = [];
        String(incoming || "").replace(/\r/g, "").split("\n").forEach(function (line) {
            var key = line.trim();
            if (key && !seen[key]) {
                seen[key] = true;
                added.push(line);
            }
        });
        if (added.length === 0) {
            return { text: base, added: 0 };
        }
        var trimmed = base.replace(/\n+$/, "");
        return { text: (trimmed ? trimmed + "\n" : "") + added.join("\n") + "\n", added: added.length };
    }

    function downloadText(filename, text, mime) {
        var blob = new root.Blob([text], { type: mime || "text/plain" });
        var url = root.URL.createObjectURL(blob);
        var a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        root.setTimeout(function () { root.URL.revokeObjectURL(url); }, 1000);
    }

    function renderRulesCheck(res) {
        var box = document.getElementById("karamazov-rules-check");
        if (!box) {
            return;
        }
        var lists = res && res.lists && typeof res.lists === "object" ? res.lists : null;
        if (!lists) {
            box.className = "alert alert-danger __mt";
            box.textContent = (res && res.error) ? String(res.error) : "The check did not return a result.";
            return;
        }
        var anySkipped = false;
        var parts = [];
        Object.keys(RULES_LIST_LABELS).forEach(function (key) {
            var item = lists[key] || {};
            var count = Number(item.count) || 0;
            var skipped = Number(item.skipped) || 0;
            var row = el("div", "");
            row.appendChild(el("strong", "", RULES_LIST_LABELS[key] + ": "));
            row.appendChild(document.createTextNode(count + " used" + (skipped ? ", " + skipped + " skipped" : "")));
            if (skipped && Array.isArray(item.skipped_lines)) {
                anySkipped = true;
                var ul = el("ul", "karamazov-check-list");
                item.skipped_lines.forEach(function (line) { ul.appendChild(el("li", "", line)); });
                row.appendChild(ul);
            }
            parts.push(row);
        });
        box.className = (anySkipped ? "alert alert-warning" : "alert alert-success") + " __mt";
        box.replaceChildren.apply(box, parts);
    }

    function initRulesPage() {
        var $ = root.jQuery;
        if ($ && $.fn && typeof $.fn.UIBootgrid === "function") {
            $("#grid-custom-feeds").UIBootgrid({
                search: "/api/karamazov/settings/searchCustomFeeds",
                get: "/api/karamazov/settings/getCustomFeed/",
                set: "/api/karamazov/settings/setCustomFeed/",
                add: "/api/karamazov/settings/addCustomFeed",
                del: "/api/karamazov/settings/delCustomFeed/",
                toggle: "/api/karamazov/settings/toggleCustomFeed/",
                options: {
                    formatters: {
                        karamazovSafeText: karamazovSafeTextFormatter
                    }
                }
            });
        }
        initSimpleFormPage("frm_rules", "btn-save-rules", "btn-apply-rules");

        var pick = document.getElementById("karamazov-list-pick");
        var listFile = document.getElementById("karamazov-list-file");
        var importBtn = document.getElementById("btn-list-import");
        if (importBtn && listFile && pick) {
            importBtn.addEventListener("click", function () {
                listFile.value = "";
                listFile.click();
            });
            listFile.addEventListener("change", function () {
                var area = document.getElementById(pick.value);
                readFileText(listFile.files && listFile.files[0], MAX_IMPORT_BYTES).then(function (text) {
                    if (!area) {
                        throw new Error("List field not found.");
                    }
                    var merged = appendUniqueLines(area.value, text);
                    area.value = merged.text;
                    showBanner("success", merged.added + " new line(s) added. Save, then Apply to use them.");
                }).catch(function (err) {
                    showBanner("danger", err.message);
                });
            });
        }
        var dlBtn = document.getElementById("btn-list-download");
        if (dlBtn && pick) {
            dlBtn.addEventListener("click", function () {
                var area = document.getElementById(pick.value);
                var name = pick.value.split(".").pop() + (pick.value.indexOf("suricata") >= 0 ? ".rules" : ".txt");
                downloadText(name, area ? area.value : "");
            });
        }

        var checkBtn = document.getElementById("btn-check-rules");
        if (checkBtn) {
            checkBtn.addEventListener("click", function () {
                saveForm("frm_rules", function () {
                    showBanner("info", "Checking every line...");
                    apiPost("/api/karamazov/policy/checkCustomLists", {}).then(function (res) {
                        renderRulesCheck(res);
                        if (res && res.lists) {
                            showBanner("success", "Check finished. Choose Save and apply to use the lists.");
                        } else {
                            showBanner("danger", "The lists could not be checked.");
                        }
                    }).catch(function (err) {
                        showBanner("danger", err.message || "Check failed.");
                    });
                });
            });
        }

        var exportBtn = document.getElementById("btn-bundle-export");
        if (exportBtn) {
            exportBtn.addEventListener("click", function () {
                apiGet("/api/karamazov/policy/exportRules").then(function (bundle) {
                    var stamp = new Date().toISOString().slice(0, 10);
                    downloadText("karamazov-rules-" + stamp + ".json", JSON.stringify(bundle, null, 2), "application/json");
                }).catch(function (err) {
                    showBanner("danger", err.message || "Export failed.");
                });
            });
        }
        var bundleFile = document.getElementById("karamazov-bundle-file");
        var bundleBtn = document.getElementById("btn-bundle-import");
        var modeSel = document.getElementById("karamazov-bundle-mode");
        if (bundleBtn && bundleFile) {
            bundleBtn.addEventListener("click", function () {
                bundleFile.value = "";
                bundleFile.click();
            });
            bundleFile.addEventListener("change", function () {
                var mode = modeSel && modeSel.value === "replace" ? "replace" : "merge";
                readFileText(bundleFile.files && bundleFile.files[0], 8 * 1024 * 1024).then(function (text) {
                    if (mode === "replace" && !root.confirm("Replace every list, feed and DPI rule that this file contains?")) {
                        return null;
                    }
                    return apiPost("/api/karamazov/policy/importRules", { bundle: text, mode: mode });
                }).then(function (res) {
                    if (res === null) {
                        return;
                    }
                    if (res && res.ok) {
                        showBanner("success", "Imported (" + mode + "): " + (res.feeds_added || 0) + " feed(s), "
                            + (res.dpi_added || 0) + " DPI rule(s), lists: " + ((res.lists || []).join(", ") || "none")
                            + ". Choose Save and apply to use them.");
                        loadForm("frm_rules");
                        if ($ && $.fn && typeof $.fn.bootgrid === "function") {
                            $("#grid-custom-feeds").bootgrid("reload");
                        }
                    } else {
                        var errs = res && Array.isArray(res.errors) ? res.errors.join(" | ") : "Import failed.";
                        showBanner("danger", errs);
                    }
                }).catch(function (err) {
                    showBanner("danger", err.message || "Import failed.");
                });
            });
        }
    }

    function bootPage() {
        if (typeof document === "undefined") {
            return;
        }
        var pageRoot = document.querySelector("[data-karamazov-page]");
        if (!pageRoot) {
            return;
        }
        var page = pageRoot.getAttribute("data-karamazov-page");
        // Show every field's explanation by default; OPNsense hides them behind a "full help" toggle.
        if (typeof document.querySelectorAll === "function") {
            var helps = document.querySelectorAll('.karamazov-page form [data-for^="help_for_"]');
            for (var h = 0; h < helps.length; h += 1) {
                helps[h].classList.remove("hidden");
            }
        }
        if (page === "dashboard") {
            initDashboardPage();
        } else if (page === "threats") {
            initThreatsPage();
        } else if (page === "inspection") {
            initInspectionPage();
        } else if (page === "dpi") {
            initDpiPage();
        } else if (page === "heuristics") {
            initSimpleFormPage("frm_heuristics", "btn-save-heuristics", "btn-apply-heuristics");
        } else if (page === "antivirus") {
            initAntivirusPage();
        } else if (page === "policy") {
            initPolicyPage();
        } else if (page === "rules") {
            initRulesPage();
        }
    }

    if (typeof document !== "undefined") {
        if (root.jQuery && typeof root.jQuery === "function") {
            // OPNsense adds the CSRF header in its own jQuery ready handler, which runs after ours.
            // Defer one tick so our first POST carries the token instead of failing with 403.
            root.jQuery(function () {
                root.setTimeout(bootPage, 0);
            });
        } else if (document.readyState === "loading") {
            document.addEventListener("DOMContentLoaded", bootPage);
        } else {
            bootPage();
        }
    }

    root.KaramazovUI = {
        isValidIpOrCidr: isValidIpOrCidr,
        isValidSha256: isValidSha256,
        escapeText: escapeText,
        karamazovSafeTextFormatter: karamazovSafeTextFormatter,
        nextBackoffMs: nextBackoffMs,
        prependCappedRow: prependCappedRow,
        trackSeenId: trackSeenId,
        formatApiError: formatApiError,
        appendUniqueLines: appendUniqueLines,
        blockableAddress: blockableAddress,
        MAX_STREAM_ROWS: MAX_STREAM_ROWS,
        MAX_SEEN_IDS: MAX_SEEN_IDS
    };

    if (typeof module !== "undefined" && module.exports) {
        module.exports = root.KaramazovUI;
    }
}(typeof window !== "undefined" ? window : globalThis));
