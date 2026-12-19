/*
 * Copyright (C) 2026 Karamazov NGFW Contributors
 * All rights reserved.
 */
export default class KaramazovStatus extends BaseWidget {
    constructor() {
        super();
        this.tickTimeout = 10;
    }

    _text(key, fallback) {
        if (this.translations && this.translations[key]) {
            return String(this.translations[key]);
        }
        return fallback;
    }

    _safeWidgetId() {
        const raw = String(this.id || "karamazovstatus");
        return raw.replace(/[^a-zA-Z0-9_-]/g, "") || "karamazovstatus";
    }

    _makeRow(labelText, initialValue, fieldKey) {
        const row = document.createElement("div");
        row.className = "karamazov-widget-row";
        row.style.display = "flex";
        row.style.justifyContent = "space-between";
        row.style.padding = "4px 0";

        const label = document.createElement("span");
        label.textContent = labelText;

        const value = document.createElement("strong");
        value.setAttribute("data-karamazov-field", fieldKey);
        value.textContent = initialValue;

        row.appendChild(label);
        row.appendChild(value);
        return row;
    }

    getMarkup() {
        this.title = this._text("title", "Karamazov NGFW Status");

        const container = document.createElement("div");
        container.className = "karamazov-status-widget";
        container.setAttribute("data-karamazov-widget-id", this._safeWidgetId());
        container.style.padding = "6px 10px";

        container.appendChild(this._makeRow(this._text("service_status", "Service Status"), "-", "status"));
        container.appendChild(this._makeRow(this._text("total_findings", "Total Findings"), "0", "total"));
        container.appendChild(this._makeRow(this._text("high_severity", "High Severity"), "0", "high"));
        container.appendChild(this._makeRow(this._text("blocked_actions", "Blocked Actions"), "0", "blocked"));
        container.appendChild(this._makeRow(this._text("active_feeds", "Active Feeds"), "0", "feeds"));

        const footer = document.createElement("div");
        footer.style.marginTop = "8px";
        const link = document.createElement("a");
        link.href = "/ui/karamazov/index/dashboard";
        link.className = "btn btn-default btn-xs";
        link.textContent = this._text("open_dashboard", "Open Karamazov Dashboard");
        footer.appendChild(link);

        container.appendChild(footer);

        if (typeof window !== "undefined" && typeof window.jQuery === "function") {
            return window.jQuery(container);
        }
        return container;
    }

    _getLiveRoot() {
        if (typeof document === "undefined" || typeof document.querySelector !== "function") {
            return null;
        }
        return document.querySelector('[data-karamazov-widget-id="' + this._safeWidgetId() + '"]');
    }

    async onMarkupRendered() {
        // WidgetInstance.start triggers the initial tick immediately after render.
    }

    async onWidgetTick() {
        const root = this._getLiveRoot();
        const getField = (fieldKey) => (root ? root.querySelector('[data-karamazov-field="' + fieldKey + '"]') : null);
        const statusEl = getField("status");

        try {
            const [svc, summary] = await Promise.all([
                this.ajaxCall("/api/karamazov/service/status"),
                this.ajaxCall("/api/karamazov/threats/summary")
            ]);

            if (statusEl) {
                const running = svc && svc.status === "running";
                statusEl.textContent = running
                    ? this._text("running", "Running")
                    : this._text("stopped", "Stopped");
                statusEl.className = running ? "text-success" : "text-danger";
            }
            if (summary && root) {
                const totalEl = getField("total");
                const highEl = getField("high");
                const blockedEl = getField("blocked");
                const feedsEl = getField("feeds");
                if (totalEl) {
                    totalEl.textContent = String(Number(summary.total_findings) || 0);
                }
                if (highEl) {
                    highEl.textContent = String(Number(summary.high_severity) || 0);
                }
                if (blockedEl) {
                    blockedEl.textContent = String(Number(summary.blocked_actions) || 0);
                }
                if (feedsEl) {
                    const feedCount = summary.feeds ? summary.feeds.active_feed_count : 0;
                    feedsEl.textContent = String(Number(feedCount) || 0);
                }
            }
        } catch (_err) {
            if (statusEl) {
                statusEl.textContent = this._text("unavailable", "Telemetry unavailable");
                statusEl.className = "text-warning";
            }
        }
    }
}
