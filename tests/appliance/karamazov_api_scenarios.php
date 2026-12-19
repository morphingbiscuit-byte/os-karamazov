<?php
// Appliance scenarios: drive the real Karamazov API
// controllers through OPNsense's MVC and configd. Run on the appliance as root:
//   cd /usr/local/opnsense/mvc && php /path/to/karamazov_api_scenarios.php
// It snapshots and restores custom.yar, so run it on a box you may change.
// Unauthenticated access is checked separately: POST /api/karamazov/... must answer 302 or 401.
require_once 'script/load_phalcon.php';
use OPNsense\Karamazov\Api\PolicyController;
use OPNsense\Karamazov\Api\ServiceController;
use OPNsense\Karamazov\Api\ThreatsController;
$fails = 0;
function check($name, $cond, $detail = '') { global $fails; if (!$cond) { $fails++; } printf("%s  %s %s\n", $cond ? 'PASS' : 'FAIL', $name, $cond ? '' : substr(json_encode($detail), 0, 300)); }
function call($ctl, $action, $method = 'POST', $post = [], ...$args) {
    $_SERVER['REQUEST_METHOD'] = $method; $_POST = $post; $_GET = [];
    $c = new $ctl();
    $c->request = new \OPNsense\Mvc\Request();
    $c->session = new \OPNsense\Mvc\Session();
    $c->response = new \OPNsense\Mvc\Response();
    return $c->$action(...$args);
}
// Scenario 1: create, list and restore a selected snapshot through the controller.
$target = '/usr/local/etc/karamazov/custom.yar';
$orig = file_get_contents($target);
$snap = call(PolicyController::class, 'snapshotAction');
check('S1 snapshot created via configd', !empty($snap['ok']) && !empty($snap['snapshot_id']), $snap);
$id = $snap['snapshot_id'] ?? '';
$list = call(PolicyController::class, 'listSnapshotsAction');
check('S1 snapshot listed', !empty($list['ok']) && in_array($id, array_column($list['snapshots'] ?? [], 'id')) || str_contains(json_encode($list), $id), $list);
file_put_contents($target, $orig . "/* scenario drift marker */\n");
$rb = call(PolicyController::class, 'rollbackAction', 'POST', ['snapshot_id' => $id]);
check('S1 restore ok', !empty($rb['ok']), $rb);
check('S1 file content restored', file_get_contents($target) === $orig);
// Scenario 2: invalid or non-POST snapshot operations are refused before configd.
foreach (['../etc/passwd', '', 'a b', str_repeat('a', 80), "x\n", 'nonexistent-snapshot-0001'] as $bad) {
    $r = call(PolicyController::class, 'rollbackAction', 'POST', ['snapshot_id' => $bad]);
    check('S2 rejects snapshot id ' . json_encode($bad), empty($r['ok']), $r);
}
$r = call(PolicyController::class, 'rollbackAction', 'POST', ['snapshot_id' => ['array']]);
check('S2 rejects array snapshot id', empty($r['ok']), $r);
foreach (['snapshotAction', 'listSnapshotsAction', 'rollbackAction'] as $a) {
    $r = call(PolicyController::class, $a, 'GET');
    check("S2 $a refuses GET", empty($r['ok']), $r);
}
check('S2 custom.yar untouched by rejected calls', file_get_contents($target) === $orig);
// Scenario 3: service and threat operations reach the intended configd actions.
$st = call(ServiceController::class, 'statusAction', 'GET');
check('S3 service status routed', str_contains(json_encode($st), 'karamazov_enforcer'), $st);
$sum = call(ThreatsController::class, 'summaryAction', 'GET');
check('S3 threats summary routed', is_array($sum) && (isset($sum['total_findings']) || isset($sum['ok'])), $sum);
$q = call(ThreatsController::class, 'queryAction', 'GET');
check('S3 threats query routed', is_array($q) && !isset($q['error']), $q);
// First host of the first private (RFC 1918) protected net, the admin link; read at run time.
$admin = null;
foreach (file('/usr/local/etc/karamazov/protected-nets.conf') as $ln) {
    if (preg_match('/^\s*((?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.[\d.]+)\/(\d+)/', $ln, $m)) { $admin = long2ip(ip2long($m[1]) + ((int)$m[2] < 31 ? 1 : 0)); break; }
}
check('S3 found a protected address to test', $admin !== null);
$ban = call(ThreatsController::class, 'banAction', 'POST', ['ip' => (string)$admin, 'ttl' => '60']);
check('S3 ban of protected admin address refused', empty($ban['ok']), $ban);
$ban2 = call(ThreatsController::class, 'banAction', 'POST', ['ip' => '1; reboot']);
check('S3 ban rejects injection payload', empty($ban2['ok']), $ban2);
$ql = call(ThreatsController::class, 'quarantineListAction', 'GET');
check('S3 quarantine list routed', is_array($ql), $ql);
echo $fails === 0 ? "ALL SCENARIOS PASS\n" : "FAILURES: $fails\n";
exit($fails === 0 ? 0 : 1);
