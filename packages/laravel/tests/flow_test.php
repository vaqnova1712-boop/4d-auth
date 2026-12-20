<?php
// Replays a real passkey flow recorded from Chrome against the Node server.
// Proves the PHP core verifies the same bytes and produces the same hashes.
// Run: php tests/flow_test.php

spl_autoload_register(function ($c) {
    $p = 'Vaqnova\\FourDAuth\\';
    if (str_starts_with($c, $p)) require __DIR__ . '/../src/' . str_replace('\\', '/', substr($c, strlen($p))) . '.php';
});

use Vaqnova\FourDAuth\Core\FourD;
use Vaqnova\FourDAuth\Core\MemoryStore;

$V = json_decode(file_get_contents(__DIR__ . '/flow.json'), true);
$USER = ['id' => $V['userId'], 'name' => 'test@example.com'];
$G = $V['approve']['gesture'];
$fails = 0;
function check(string $name, bool $ok, string $info = ''): void {
    global $fails;
    echo ($ok ? 'PASS ' : 'FAIL ') . $name . ($info !== '' ? "  [$info]" : '') . "\n";
    if (!$ok) $fails++;
}
function make(array $V, string $G, array $txChange = [], ?int $now = null): array {
    $t = $V['tx'];
    $store = new MemoryStore();
    $store->createTx(array_merge(['id' => $t['id'], 'user_id' => $t['userId'], 'payee' => $t['payee'], 'amount' => $t['amount'], 'currency' => $t['currency'],
        'nonce' => $t['nonce'], 'issued_at' => $t['issuedAt'], 'expires_at' => $t['expiresAt'], 'status' => 'pending'], $txChange));
    $c = $V['credential'];
    $store->saveCredential(['id' => $c['id'], 'user_id' => $c['userId'], 'public_key' => $c['publicKey'], 'alg' => $c['alg'], 'sign_count' => 0, 'transports' => $c['transports'], 'created_at' => $c['createdAt']]);
    $store->saveSecret($t['userId'], FourD::hashGesture($G));
    $at = $now ?? $t['issuedAt'] + 1000;
    return [new FourD($V['rpId'], [$V['origin']], $store, now: fn () => $at), $store];
}

// registration of the recorded passkey
$reg = $V['register'];
$cd = json_decode(base64_decode(strtr($reg['credential']['response']['clientDataJSON'], '-_', '+/')), true);
$store = new MemoryStore();
$store->saveRegChallenge($USER['id'], $cd['challenge'], PHP_INT_MAX);
$f = new FourD($V['rpId'], [$V['origin']], $store);
[$s, $out] = $f->handle('register-verify', $USER, $reg);
check('register recorded passkey', $s === 200 && $out['ok'] === true, json_encode($out));
[$s, $out] = $f->handle('register-verify', $USER, $reg);
check('registration challenge is single-use', ($out['error'] ?? '') === 'no_challenge');

// approval: same hash as Node
[$f, $store] = make($V, $G);
[$s, $out] = $f->handle('pay-approve', $USER, $V['approve']);
check('approve recorded payment', $s === 200, json_encode($out));
check('approval hash matches Node exactly', ($out['approvalHash'] ?? '') === $V['expectedApprovalHash']);
[$s, $out] = $f->handle('pay-approve', $USER, $V['approve']);
check('replay blocked', ($out['error'] ?? '') === 'tx_used');
check('ledger verifies', $f->verifyLedger() === ['ok' => true, 'blocks' => 1, 'bad' => []]);
$store->txs[$V['tx']['id']]['amount'] *= 100;
check('edited receipt caught', $f->verifyLedger()['bad'] === [1]);

foreach ([['amount' => $V['tx']['amount'] * 10], ['payee' => 'Attacker']] as $chg) {
    [$f] = make($V, $G, $chg);
    [$s, $out] = $f->handle('pay-approve', $USER, $V['approve']);
    check('changed ' . array_key_first($chg) . ' rejected', ($out['error'] ?? '') === 'bad_client_data');
}

[$f] = make($V, $G);
$wrong = $V['approve']; $wrong['gesture'] = '4dkey-v1|RXW+,P1.1,P5.0,RYW-,P7.3,RXY-';
$errs = [];
for ($i = 0; $i < 5; $i++) $errs[] = $f->handle('pay-approve', $USER, $wrong)[1]['error'];
check('wrong 4D key x5 locks', $errs === ['wrong_gesture', 'wrong_gesture', 'wrong_gesture', 'wrong_gesture', 'locked'], implode(',', $errs));
check('locked even with right key', $f->handle('pay-approve', $USER, $V['approve'])[1]['error'] === 'locked');

[$f] = make($V, $G);
$bad = $V['approve']; $sig = $bad['credential']['response']['signature'];
$bad['credential']['response']['signature'] = substr($sig, 0, -4) . (str_ends_with($sig, 'AAAA') ? 'BBBB' : 'AAAA');
check('bad signature rejected', $f->handle('pay-approve', $USER, $bad)[1]['error'] === 'bad_signature');
check('other user rejected', $f->handle('pay-approve', ['id' => 'someone-else'], $V['approve'])[1]['error'] === 'unknown_tx');
check('signed-out rejected', $f->handle('pay-approve', null, $V['approve'])[1]['error'] === 'unauthenticated');

[$f] = make($V, $G, [], $V['tx']['expiresAt'] + 1);
check('expired rejected', $f->handle('pay-approve', $USER, $V['approve'])[1]['error'] === 'tx_expired');

[$f, $store] = make($V, $G);
[$s, $out] = $f->handle('pay-challenge', $USER, ['payee' => 'Rahul Sharma', 'amount' => 500000]);
check('pay-challenge works', $s === 200 && strlen($out['poseSeed']) === 64 && $out['publicKey']['allowCredentials'][0]['id'] === $V['credential']['id']);
check('fractional amount rejected', $f->handle('pay-challenge', $USER, ['payee' => 'x', 'amount' => 10.5])[1]['error'] === 'bad_request');

echo $fails ? "\n$fails FAILED\n" : "\nall passed\n";
exit($fails ? 1 : 0);
