// Boot the real policy page against a small DOM and controlled configd replies.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const view = fs.readFileSync(process.argv[2], "utf8");
const nodes = {};
function element() {
    return {
        children: [], disabled: false, value: "",
        addEventListener(type, callback) { this[type] = callback; },
        replaceChildren(...items) { this.children = items; },
        appendChild(item) { this.children.push(item); }
    };
}
for (const match of view.matchAll(/id="([^"]+)"/g)) nodes[match[1]] = element();
global.document = {
    querySelector: () => ({ getAttribute: () => "policy" }),
    createElement: element,
    getElementById: id => nodes[id]
};
const calls = [];
global.ajaxGet = (url, params, done) => done({}, "success");
global.ajaxCall = (url, params, done) => calls.push({url, params, done});
let confirmed = false;
global.confirm = message => confirmed && message.includes("snap-1");
require(process.argv[3]);
const tick = () => new Promise(resolve => setImmediate(resolve));
async function reply(action, data, params = {}) {
    const call = calls.shift();
    assert.ok(call, "Expected " + action);
    assert.equal(call.url, "/api/karamazov/policy/" + action);
    assert.deepEqual(call.params, params);
    call.done(data, "success");
    await tick();
}
(async () => {
    const select = nodes["snapshot-select"];
    const restore = nodes["btn-snapshot-restore"];
    const create = nodes["btn-snapshot-create"];
    const refresh = nodes["btn-snapshot-refresh"];
    await reply("listSnapshots", {ok:true, snapshots:[]});
    assert.equal(restore.disabled, true);
    create.click();
    assert.equal(create.disabled, true);
    await reply("snapshot", {ok:true, snapshot_id:"snap-1"});
    const data = {ok:true, snapshots:[
        {snapshot_id:"snap-1", created_at_utc:"2026-12-18T00:00:00Z", files:["custom.yar"]},
        {snapshot_id:"../bad", files:["custom.yar"]}
    ]};
    await reply("listSnapshots", data);
    assert.deepEqual(select.children.map(o => o.value), ["snap-1"]);
    assert.equal(restore.disabled, false);
    select.value = "snap-1";
    restore.click();
    assert.equal(calls.length, 0);
    confirmed = true;
    restore.click();
    assert.equal(refresh.disabled, true);
    await reply("rollback", {ok:false, error:"Integrity check failed"}, {snapshot_id:"snap-1"});
    assert.match(nodes["snapshot-status"].textContent, /Integrity check failed/);
    assert.equal(refresh.disabled, false);
    restore.click();
    await reply("rollback", {ok:true, snapshot_id:"snap-1", restored_files:["custom.yar"]}, {snapshot_id:"snap-1"});
    assert.match(nodes["snapshot-status"].textContent, /Restored.*snap-1/);
    refresh.click();
    await reply("listSnapshots", {ok:false});
    assert.equal(restore.disabled, true);
    assert.equal(select.children.length, 0);
    assert.equal(create.disabled, false);
    assert.equal(calls.length, 0);
    nodes["btn-ml-rollback-prev"].click();
    await reply("mlRollback", {ok:true, target_used:"factory-default", active_sha256:"a".repeat(64)},
        {target:"previous"});
    assert.match(nodes["karamazov-status-banner"].textContent, /factory-default/);
    assert.match(nodes["karamazov-status-banner"].className, /warning/);
})().catch(err => { console.error(err); process.exitCode = 1; });
