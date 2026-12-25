"use strict";
/* Render the LuCI overview page without LuCI: node luci_overview.js VIEW.js < answer.json
 * answer.json is what the router's overview call returned ({} for no answer). Prints the text of each part of the page,
 * and what the calls behind its buttons were given. */
const fs = require("fs");
const vm = require("vm");

const byId = {};
class Node {
  constructor(tag, attrs, children) {
    this.tag = tag; this.attrs = attrs || {}; this.children = [];
    this.value = this.attrs.value || "";
    if (this.attrs.id) byId[this.attrs.id] = this;
    this.fill(children);
  }
  appendChild(c) { this.children.push(c); if (c.attrs && c.attrs.id) byId[c.attrs.id] = c; return c; }
  fill(children) {
    // As in LuCI: only a list makes text nodes, a lone string is read as HTML.
    if (typeof children === "string" && /[<&]/.test(children)) throw new Error("text used as HTML: " + children);
    (Array.isArray(children) ? children : [children]).forEach((c) => { if (c !== "" && c != null) this.children.push(c); });
  }
  text() { return this.children.map((c) => (c instanceof Node ? c.text() : String(c))).join(" ").replace(/\s+/g, " ").trim(); }
  find(test) { return this.children.flatMap((c) => (c instanceof Node ? (test(c) ? [c] : []).concat(c.find(test)) : [])); }
  chosen() { const o = this.find((n) => n.attrs.selected)[0]; if (o) this.value = o.value; return this; }
  scrollIntoView() {}
  contains(n) { return n === this || this.find((c) => c === n).length > 0; }
  querySelector() { return this.find((n) => n.hovered)[0] || null; }
  focus() {}
}
// eslint-disable-next-line no-extend-native
String.prototype.format = function (...args) { return this.replace(/%[sd]/g, () => String(args.shift())); };

const answer = JSON.parse(fs.readFileSync(0, "utf8"));
const calls = [];
const notices = [];
const rpc = { declare: (d) => (...args) => {
  calls.push([d.method, ...args]);
  return Promise.resolve(d.method === "overview" ? answer : { ok: false, status: "blocked_protected" });
} };
const ui = { createHandlerFn: (self, fn) => (typeof fn === "string" ? () => self[fn]() : fn),
  addNotification: (_t, node) => notices.push(node.text()) };
const doc = { getElementById: (id) => byId[id], hidden: false, activeElement: null, getSelection: () => null };
const page = vm.compileFunction(fs.readFileSync(process.argv[2], "utf8"), ["view", "rpc", "ui", "poll", "dom", "E", "L", "_", "document"])(
  { extend: (o) => o }, rpc, ui, { add() {} }, { content(node, children) { node.children = []; node.fill([children]); } },
  (tag, attrs, children) => new Node(tag, attrs, children).chosen(),
  { resolveDefault: (p) => p, url: (u) => "/cgi-bin/luci/" + u }, (s) => s, doc);

(async () => {
  const root = page.render(await page.load());
  const out = {};
  const parts = () => ["k-status", "k-threats-wrap", "k-bans-wrap", "k-silenced-wrap"].forEach((id) => { out[id] = byId[id].text(); });
  parts();
  out.links = root.find((n) => n.tag === "a").map((n) => n.attrs.href);
  const offered = root.find((n) => /^Block \S/.test(n.attrs["aria-label"] || ""));
  out.offered = offered.map((n) => n.attrs["aria-label"]);
  if (offered.length) offered[0].attrs.click({ preventDefault() {} });
  out.field = byId["k-ban-ip"].value;
  await page.ban();
  await page.updateFeeds();
  await page.refresh(true);
  parts();
  out.calls = calls.filter((c) => c[0] !== "overview");
  out.notices = notices;
  // What the timer brings leaves alone what somebody is using, and a hidden page asks nothing.
  const wrap = byId["k-threats-wrap"];
  const before = wrap.children[0];
  const button = wrap.find((n) => n.tag === "button")[0];
  if (button) {
    button.hovered = true;
    await page.refresh(false, true);
    out.kept = wrap.children[0] === before;
    button.hovered = false;
    await page.refresh(false, true);
    out.replaced = wrap.children[0] !== before;
  }
  const asked = calls.length;
  doc.hidden = true;
  await page.refresh(false, true);
  out.hidden_asks = calls.length - asked;
  process.stdout.write(JSON.stringify(out));
})().catch((e) => { console.error(e); process.exit(1); });
