/*
 * Behaviour checks for karamazov-ui.js on a small fake DOM, so the CI gate
 * needs nothing beyond node. Run: node tests/ui_behaviour.js <karamazov-ui.js>
 * Prints "UI_BEHAVIOUR_OK <n>" when every scenario passes.
 */
"use strict";

const assert = require("assert");
const path = require("path");

const UI_PATH = path.resolve(process.argv[2] || path.join(__dirname, "..", "opnsense-plugin", "src", "opnsense", "www", "js", "karamazov", "karamazov-ui.js"));
const realSetImmediate = setImmediate;

// ---------------------------------------------------------------- fake DOM

class FakeClassList {
    constructor(node) { this.node = node; }
    _list() { return this.node.className.split(/\s+/).filter(Boolean); }
    add(c) { const l = this._list(); if (!l.includes(c)) { l.push(c); } this.node.className = l.join(" "); }
    remove(c) { this.node.className = this._list().filter((x) => x !== c).join(" "); }
    contains(c) { return this._list().includes(c); }
}

class FakeNode {
    constructor(doc, tag) {
        this.ownerDocument = doc;
        this.tagName = String(tag || "#text").toUpperCase();
        this.children = [];
        this.parentNode = null;
        this.attributes = {};
        this.className = "";
        this.classList = new FakeClassList(this);
        this._text = "";
        this.listeners = {};
        this.disabled = false;
        this.value = "";
    }
    get id() { return this.attributes.id || ""; }
    set id(v) { this.attributes.id = String(v); }
    get firstChild() { return this.children[0] || null; }
    get lastElementChild() { return this.children[this.children.length - 1] || null; }
    get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
    set textContent(v) { this.children.forEach((c) => { c.parentNode = null; }); this.children = []; this._text = String(v); }
    setAttribute(k, v) { this.attributes[k] = String(v); }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; }
    hasAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attributes, k); }
    _detach(n) { if (n.parentNode) { n.parentNode.removeChild(n); } }
    appendChild(n) { this._detach(n); n.parentNode = this; this.children.push(n); return n; }
    insertBefore(n, ref) {
        this._detach(n);
        n.parentNode = this;
        const i = ref ? this.children.indexOf(ref) : -1;
        if (i < 0) { this.children.push(n); } else { this.children.splice(i, 0, n); }
        return n;
    }
    removeChild(n) {
        const i = this.children.indexOf(n);
        if (i < 0) { throw new Error("removeChild: not a child"); }
        this.children.splice(i, 1);
        n.parentNode = null;
        if (this.ownerDocument.activeElement && !this.ownerDocument.body.contains(this.ownerDocument.activeElement)) {
            this.ownerDocument.activeElement = this.ownerDocument.body;  // what a browser does with focus on a removed node
        }
        return n;
    }
    replaceChild(n, old) { this.insertBefore(n, old); return this.removeChild(old); }
    replaceChildren(...nodes) {
        this.children.slice().forEach((c) => this.removeChild(c));
        this._text = "";
        nodes.forEach((n) => this.appendChild(n));
    }
    contains(n) {
        for (let cur = n; cur; cur = cur.parentNode) { if (cur === this) { return true; } }
        return false;
    }
    focus() { this.ownerDocument.activeElement = this; }
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
    dispatch(type, ev) { (this.listeners[type] || []).forEach((fn) => fn(Object.assign({ currentTarget: this, target: this }, ev))); }
    click() { if (!this.disabled) { this.dispatch("click"); } }
    _all() { const out = []; const walk = (n) => { n.children.forEach((c) => { out.push(c); walk(c); }); }; walk(this); return out; }
    _matches(sel) {
        // Supports: tag, .class, [attr], [attr="v"], [attr^="v"], :not([attr]) and combinations, no descendants.
        let rest = sel.trim();
        if (rest.endsWith(":hover")) { if (!this.hovered) { return false; } rest = rest.slice(0, -6); }
        const notM = rest.match(/:not\(\[([\w-]+)\]\)/);
        if (notM) { if (this.hasAttribute(notM[1])) { return false; } rest = rest.replace(notM[0], ""); }
        const attrRe = /\[([\w-]+)(?:(\^?=)"([^"]*)")?\]/g;
        let m;
        while ((m = attrRe.exec(rest)) !== null) {
            const v = this.getAttribute(m[1]);
            if (v === null) { return false; }
            if (m[2] === "=" && v !== m[3]) { return false; }
            if (m[2] === "^=" && !v.startsWith(m[3])) { return false; }
        }
        rest = rest.replace(attrRe, "");
        const tagM = rest.match(/^[a-zA-Z0-9]+/);
        if (tagM && this.tagName !== tagM[0].toUpperCase()) { return false; }
        const classes = (rest.match(/\.[\w-]+/g) || []).map((c) => c.slice(1));
        return classes.every((c) => this.classList.contains(c));
    }
    querySelectorAll(sel) {
        if (/\s/.test(sel.trim())) { return []; }  // descendant selectors unused by the scenarios
        return this._all().filter((n) => n._matches(sel));
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
}

function makeDocument() {
    const doc = { listeners: {}, visibilityState: "visible", readyState: "complete" };
    doc.body = new FakeNode(doc, "body");
    doc.activeElement = doc.body;
    doc.createElement = (tag) => new FakeNode(doc, tag);
    doc.createTextNode = (text) => { const n = new FakeNode(doc, "#text"); n._text = String(text); return n; };
    doc.getElementById = (id) => doc.body._all().find((n) => n.id === id) || null;
    doc.querySelector = (sel) => doc.body.querySelector(sel);
    doc.querySelectorAll = (sel) => doc.body.querySelectorAll(sel);
    doc.addEventListener = (type, fn) => { (doc.listeners[type] = doc.listeners[type] || []).push(fn); };
    doc.cookie = "";
    return doc;
}

function add(doc, parent, tag, attrs, text) {
    const n = doc.createElement(tag);
    Object.keys(attrs || {}).forEach((k) => {
        if (k === "class") { n.className = attrs[k]; } else { n.setAttribute(k, attrs[k]); }
    });
    if (text !== undefined) { n.textContent = text; }
    parent.appendChild(n);
    return n;
}

// ---------------------------------------------------------------- environment

function makeEnv() {
    const doc = makeDocument();
    const env = { doc, gets: [], posts: [], sources: [], intervals: new Map(), nextTimer: 1, banners: [] };
    const g = globalThis;
    g.document = doc;
    g.confirm = () => true;
    g.ajaxGet = (url, params, cb) => { env.gets.push({ url, params, cb }); };
    g.ajaxCall = (url, payload, cb) => { env.posts.push({ url, payload, cb }); };
    g.setInterval = (fn) => { const id = env.nextTimer++; env.intervals.set(id, fn); return id; };
    g.clearInterval = (id) => { env.intervals.delete(id); };
    g.setTimeout = () => env.nextTimer++;  // reconnect timers are not exercised here
    g.clearTimeout = () => {};
    g.addEventListener = () => {};
    g.EventSource = function (url) {
        this.url = url;
        this.closed = false;
        this.close = () => { this.closed = true; };
        env.sources.push(this);
    };
    delete g.jQuery;
    delete g.mapDataToFormUI;
    env.reply = (urlPart, data, which) => {
        const pending = env.gets.filter((r) => r.url.indexOf(urlPart) !== -1 && !r.done);
        const req = which === "last" ? pending[pending.length - 1] : pending[0];
        assert.ok(req, "no pending GET for " + urlPart);
        req.done = true;
        req.cb(data, "success");
    };
    env.pendingCount = (urlPart) => env.gets.filter((r) => r.url.indexOf(urlPart) !== -1 && !r.done).length;
    env.liveSources = () => env.sources.filter((s) => !s.closed);
    return env;
}

function loadUi() {
    delete require.cache[require.resolve(UI_PATH)];
    return require(UI_PATH);
}

const flush = () => new Promise((resolve) => realSetImmediate(resolve));

const ALL_RUNNING = {
    services: {
        karamazov_dpid: { running: true, pid: 11 },
        karamazov_enforcer: { running: true, pid: 12 },
        karamazov_heuristics: { running: true, pid: 13 },
        karamazov_avd: { running: false, enabled: false },
        karamazov_icapd: { running: false, enabled: false },
        karamazov_watchdog: { running: true, pid: 16 }
    }
};

function finding(id, extra) {
    return Object.assign({ id: id, ts: 1000 + id, src_ip: "198.51.100." + (id % 250), dst_ip: "203.0.113.9", detector: "beacon", score: 50, action: "log", summary: "f" + id, zone: "LAN" }, extra || {});
}

function buildDashboard(env) {
    const doc = env.doc;
    const page = add(doc, doc.body, "div", { class: "karamazov-page", "data-karamazov-page": "dashboard" });
    add(doc, page, "span", { id: "karamazov-last-updated" }, "Loading...");
    add(doc, page, "button", { id: "btn-dashboard-pause", "aria-pressed": "false" }, "Pause updates");
    add(doc, page, "span", { id: "karamazov-sse-badge", class: "label" });
    const svc = add(doc, page, "tbody", { id: "karamazov-service-cards" });
    add(doc, svc, "tr", {}, "Loading...");
    const stream = add(doc, page, "tbody", { id: "karamazov-dashboard-stream-body" });
    add(doc, stream, "tr", { class: "karamazov-empty-row" }, "No findings yet.");
    return { svc, stream };
}

function buildThreats(env) {
    const doc = env.doc;
    const page = add(doc, doc.body, "div", { class: "karamazov-page", "data-karamazov-page": "threats" });
    add(doc, page, "span", { id: "karamazov-sse-badge", class: "label" });
    add(doc, page, "form", { id: "frm-threat-filters" });
    const search = add(doc, page, "input", { id: "filter-search" });
    const limit = add(doc, page, "input", { id: "filter-limit" });
    limit.value = "2";
    add(doc, page, "button", { id: "btn-threat-search" });
    add(doc, page, "button", { id: "btn-threat-prev" });
    add(doc, page, "button", { id: "btn-threat-next" });
    add(doc, page, "span", { id: "threat-page-info", role: "status", "aria-live": "polite" });
    add(doc, page, "span", { id: "threat-new-note", class: "hidden" });
    add(doc, page, "div", { id: "karamazov-status-banner" });
    add(doc, page, "tbody", { id: "karamazov-silenced-tbody" });
    const tbody = add(doc, page, "tbody", { id: "karamazov-threats-tbody" });
    return { search, tbody };
}

// ---------------------------------------------------------------- scenarios

const scenarios = [];
function scenario(name, fn) { scenarios.push({ name, fn }); }

scenario("service poll keeps rows and focus; a state change keeps focus in the row", async () => {
    const env = makeEnv();
    const dom = buildDashboard(env);
    loadUi();
    env.reply("/service/status", ALL_RUNNING);
    await flush();
    const rows = dom.svc.children.slice();
    assert.strictEqual(rows.length, 6, "one row per daemon, placeholder removed");
    const enforcer = dom.svc.querySelector('tr[data-karamazov-service="karamazov_enforcer"]');
    const restart = enforcer.querySelector('button[data-karamazov-row-action="restart"]');
    assert.strictEqual(restart.getAttribute("aria-label"), "Restart karamazov_enforcer");
    restart.focus();

    // Same state again (a poll): nothing is rebuilt, focus stays on the same button.
    env.intervals.forEach((fn) => fn());
    env.reply("/service/status", ALL_RUNNING, "last");
    await flush();
    assert.deepStrictEqual(dom.svc.children, rows, "rows are updated in place, not replaced");
    assert.strictEqual(env.doc.activeElement, restart, "focus survives a poll");
    assert.ok(dom.svc.contains(restart), "the focused button is still in the table");

    // The enforcer stops: only its action cell changes and focus moves to its Start button.
    const stopped = JSON.parse(JSON.stringify(ALL_RUNNING));
    stopped.services.karamazov_enforcer = { running: false };
    env.intervals.forEach((fn) => fn());
    env.reply("/service/status", stopped, "last");
    await flush();
    const start = enforcer.querySelector('button[data-karamazov-row-action="start"]');
    assert.ok(start, "a stopped daemon offers Start");
    assert.strictEqual(env.doc.activeElement, start, "focus stays in the row when its buttons change");
    assert.strictEqual(enforcer.querySelector("span.label").textContent, "Stopped");
});

scenario("dashboard shows recent findings first, then streams from the newest id", async () => {
    const env = makeEnv();
    const dom = buildDashboard(env);
    loadUi();
    assert.strictEqual(env.sources.length, 0, "no stream before the preview arrives");
    const q = env.gets.find((r) => r.url.indexOf("/threats/query") !== -1);
    assert.ok(q, "the dashboard asks for recent findings");
    assert.strictEqual(q.params.limit, "20");
    env.reply("/threats/query", { ok: true, items: [finding(42), finding(41), finding(40)], max_id: 42 });
    await flush();
    const summaries = dom.stream.children.map((tr) => tr.textContent);
    assert.strictEqual(dom.stream.children.length, 3, "placeholder replaced by the preview");
    assert.ok(summaries[0].indexOf("f42") !== -1 && summaries[2].indexOf("f40") !== -1, "newest on top");
    assert.strictEqual(env.sources.length, 1);
    assert.ok(/since_id=42$/.test(env.sources[0].url), "stream continues after the preview: " + env.sources[0].url);
    env.sources[0].onmessage({ data: JSON.stringify(finding(43)) });
    assert.ok(dom.stream.children[0].textContent.indexOf("f43") !== -1, "live finding goes on top");
});

scenario("pause stops polling and the stream; resume restarts both", async () => {
    const env = makeEnv();
    buildDashboard(env);
    loadUi();
    env.reply("/threats/query", { ok: true, items: [], max_id: 7 });
    await flush();
    const btn = env.doc.getElementById("btn-dashboard-pause");
    assert.strictEqual(env.intervals.size, 1);
    btn.click();
    assert.strictEqual(btn.getAttribute("aria-pressed"), "true");
    assert.strictEqual(btn.textContent, "Resume updates");
    assert.strictEqual(env.intervals.size, 0, "polling stopped");
    assert.strictEqual(env.liveSources().length, 0, "stream closed while paused");
    btn.click();
    assert.strictEqual(btn.getAttribute("aria-pressed"), "false");
    assert.strictEqual(env.intervals.size, 1, "polling back");
    assert.strictEqual(env.liveSources().length, 1, "stream back");
    assert.ok(/since_id=7$/.test(env.liveSources()[0].url));
});

scenario("a slow earlier search never replaces a newer one", async () => {
    const env = makeEnv();
    const dom = buildThreats(env);
    loadUi();
    env.reply("/threats/query", { ok: true, items: [finding(5)], total_exact: true, total: 1, has_more: false, max_id: 5 });
    await flush();
    dom.search.value = "old";
    env.doc.getElementById("btn-threat-search").click();
    dom.search.value = "new";
    env.doc.getElementById("btn-threat-search").click();
    assert.strictEqual(env.pendingCount("/threats/query"), 2);
    env.reply("/threats/query", { ok: true, items: [finding(2, { summary: "newer-search" })], total: null, has_more: false, max_id: 5 }, "last");
    await flush();
    env.reply("/threats/query", { ok: true, items: [finding(1, { summary: "older-search" })], total: null, has_more: false, max_id: 5 });
    await flush();
    const text = dom.tbody.textContent;
    assert.ok(text.indexOf("newer-search") !== -1, "newer reply shown");
    assert.strictEqual(text.indexOf("older-search"), -1, "stale reply dropped");
    assert.strictEqual(env.doc.getElementById("threat-page-info").textContent, "Showing 1 to 1", "no total when the server skipped the count");
});

scenario("what cannot be read is said, and a second click does nothing twice", async () => {
    const env = makeEnv();
    const dom = buildDashboard(env);
    const total = add(env.doc, dom.svc, "div", { id: "stat-total-findings" }, "...");
    loadUi();
    env.reply("/service/status", { ok: false });
    env.reply("/threats/summary", { ok: false, error: "locked" });
    env.reply("/threats/query", { ok: false });
    await flush();
    await flush();
    assert.strictEqual(total.textContent, "n/a");
    assert.ok(!dom.svc.querySelector("tr[data-karamazov-service]"), "no service is called stopped");
    assert.ok(/could not be read/.test(dom.stream.querySelector("tr").textContent), dom.stream.querySelector("tr").textContent);

    env.intervals.values().next().value();
    env.reply("/service/status", ALL_RUNNING, "last");
    await flush();
    const restart = dom.svc.querySelector('button[data-karamazov-row-action="restart"]');
    restart.click();
    restart.click();
    assert.strictEqual(env.posts.length, 1);
    env.posts[0].cb({ result: "ok" }, "success");
    await flush();
    restart.click();
    assert.strictEqual(env.posts.length, 2, "and afterwards it can be used again");
    env.posts[1].cb(undefined, "timeout");
    await flush();

    const open = env.liveSources().length;
    env.doc.visibilityState = "hidden";
    env.doc.listeners.visibilitychange.forEach((fn) => fn());
    assert.deepStrictEqual([open, env.liveSources().length], [1, 0], "a hidden page holds no stream");
    env.doc.visibilityState = "visible";
    env.doc.listeners.visibilitychange.forEach((fn) => fn());
    assert.strictEqual(env.liveSources().length, 1);
});

scenario("live findings go straight in only on the unfiltered first page", async () => {
    const env = makeEnv();
    const dom = buildThreats(env);
    loadUi();
    env.reply("/threats/query", { ok: true, items: [finding(10), finding(9)], total: 2, has_more: false, max_id: 10 });
    await flush();
    assert.strictEqual(env.sources.length, 1);
    assert.ok(/since_id=10$/.test(env.sources[0].url), "threat stream starts after the first page");
    assert.strictEqual(env.doc.getElementById("btn-threat-next").disabled, true, "no next page");
    assert.strictEqual(env.doc.getElementById("btn-threat-prev").disabled, true, "no previous page at offset 0");

    env.sources[0].onmessage({ data: JSON.stringify(finding(11)) });
    assert.strictEqual(dom.tbody.children.length, 3);
    assert.strictEqual(env.doc.getElementById("threat-page-info").textContent, "Showing 1 to 3 of 3");

    // Nothing moves under the pointer or the focus of somebody who is about to click.
    const mark = dom.tbody.querySelector("button");
    const waiting = env.doc.getElementById("threat-new-note");
    mark.hovered = true;
    env.sources[0].onmessage({ data: JSON.stringify(finding(21)) });
    mark.hovered = false;
    mark.focus();
    env.sources[0].onmessage({ data: JSON.stringify(finding(22)) });
    assert.strictEqual(dom.tbody.children.length, 3);
    assert.ok(waiting.textContent.indexOf("2 new findings") === 0, waiting.textContent);

    dom.search.value = "beacon";
    let stayed = false;
    env.doc.getElementById("frm-threat-filters").dispatch("submit", { preventDefault() { stayed = true; } });
    assert.ok(stayed, "Enter in the search field does not reload the page");
    env.reply("/threats/query", { ok: true, items: [finding(9)], total: null, has_more: false, max_id: 11 });
    await flush();
    env.sources[0].onmessage({ data: JSON.stringify(finding(12)) });
    env.sources[0].onmessage({ data: JSON.stringify(finding(13)) });
    assert.strictEqual(dom.tbody.children.length, 1, "filtered view is not changed by live rows");
    const note = env.doc.getElementById("threat-new-note");
    assert.strictEqual(note.classList.contains("hidden"), false);
    assert.ok(note.textContent.indexOf("2 new findings") === 0, note.textContent);

    dom.search.value = "";
    env.doc.getElementById("btn-threat-search").click();
    env.reply("/threats/query", { ok: true, items: [finding(13), finding(12)], total: 5, has_more: true, max_id: 13 });
    await flush();
    assert.strictEqual(note.classList.contains("hidden"), true, "a new search clears the note");
    assert.strictEqual(env.doc.getElementById("btn-threat-next").disabled, false, "more pages available");
    assert.strictEqual(env.sources.length, 1, "the stream is not restarted by later searches");
});

scenario("a mark says until when it is quiet, and Undo in the list takes it back", async () => {
    const env = makeEnv();
    const dom = buildThreats(env);
    const mark = { id: "00ff00ff00ff00ff", kind: "mark", behaviour: "beacon", device: "10.0.0.5", destination: "203.0.113.9", port: 443, until: 1750000000, largest: 0, summary: "s", devices: 1 };
    const zone = { id: "11ff00ff00ff00ff", kind: "zone", behaviour: "rare_port", port: 0, zone: "GUEST", until: 1750000000, largest: 16.04, size_of: "level", hidden: 7, devices: 5 };
    loadUi();
    env.reply("/threats/query", { ok: true, items: [finding(9, { shown_again: "ended", marked_before: 1000 })], total: 1, max_id: 9 });
    env.reply("/threats/silenced", { ok: true, items: [] });
    await flush();
    const list = env.doc.getElementById("karamazov-silenced-tbody");
    assert.strictEqual(list.textContent, "Nothing is silenced.");
    assert.ok(/mark has ended and this still happens/.test(dom.tbody.textContent), dom.tbody.textContent);

    dom.tbody._all().find((n) => n.textContent === "False alarm").click();
    env.posts[0].cb({ ok: true, silence: mark, learned: [zone] }, "success");
    await flush();
    const said = env.doc.getElementById("karamazov-status-banner").textContent;
    assert.ok(said.indexOf("Quiet until 2025-06-15 15:06:40: beacon of 10.0.0.5 to 203.0.113.9 port 443.") !== -1, said);
    assert.ok(said.indexOf("rare port in zone GUEST, device model only is quiet too") !== -1, said);

    env.reply("/threats/silenced", { ok: true, items: [mark, zone] });
    await flush();
    assert.strictEqual(list.children.length, 2);
    assert.ok(/strength 167Undo$/.test(list.children[1].textContent), list.children[1].textContent);
    list.children[0]._all().find((n) => n.tagName === "BUTTON").click();
    assert.deepStrictEqual([env.posts[1].url, env.posts[1].payload.id], ["/api/karamazov/threats/unsilence", mark.id]);
    env.posts[1].cb({ ok: true }, "success");
    await flush();
    assert.strictEqual(env.pendingCount("/threats/silenced"), 1);
    assert.strictEqual(env.pendingCount("/threats/query"), 1, "the findings are shown without the mark");
});

scenario("Save and apply saves what is on the screen first, and never a form that was not loaded", async () => {
    const env = makeEnv();
    const page = add(env.doc, env.doc.body, "div", { class: "karamazov-page", "data-karamazov-page": "heuristics" });
    const banner = add(env.doc, page, "div", { id: "karamazov-status-banner" });
    const save = add(env.doc, page, "button", { id: "btn-save-heuristics" });
    const apply = add(env.doc, page, "button", { id: "btn-apply-heuristics" });
    const saves = [];
    let loaded = null;
    globalThis.mapDataToFormUI = () => ({ done(fn) { loaded = fn; } });
    globalThis.saveFormToEndpoint = (url, form, ok, _dialog, failed) => { saves.push({ url, form, ok, failed }); };
    loadUi();
    try {
        apply.click();
        loaded({});  // the settings could not be read
        apply.click();
        save.click();
        assert.deepStrictEqual([saves.length, env.posts.length], [0, 0]);
        assert.ok(/nothing is saved/.test(banner.textContent), banner.textContent);

        loaded({ frm_heuristics: {} });
        apply.click();
        assert.deepStrictEqual([saves.length, saves[0].form, env.posts.length], [1, "frm_heuristics", 0]);
        saves[0].failed();
        assert.strictEqual(env.posts.length, 0, "nothing is applied when the form has a mistake");
        apply.click();
        saves[1].ok({});
        assert.strictEqual(env.posts[0].url, "/api/karamazov/service/reconfigure");
        env.posts[0].cb({ result: "ok" }, "success");
        await flush();
        assert.strictEqual(banner.textContent, "The settings are in use.");

        save.click();
        saves[2].ok({});
        assert.strictEqual(env.posts.length, 1);
        assert.ok(/not in use yet/.test(banner.textContent), banner.textContent);
    } finally {
        delete globalThis.mapDataToFormUI;
        delete globalThis.saveFormToEndpoint;
    }
});

(async () => {
    for (const s of scenarios) {
        try {
            await s.fn();
        } catch (err) {
            console.error("FAIL: " + s.name);
            console.error(err && err.stack ? err.stack : err);
            process.exit(1);
        }
    }
    console.log("UI_BEHAVIOUR_OK " + scenarios.length);
})();
