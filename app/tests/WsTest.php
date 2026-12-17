<?php
declare(strict_types=1);

use Mrs\Handlers\AuthReauth;
use Mrs\Handlers\AuthWhoami;
use Mrs\Security\Totp;
use Mrs\Ws\Context;
use Mrs\Ws\Dispatcher;
use Mrs\Ws\EcKey;
use Mrs\Ws\FrameCipher;
use Mrs\Ws\Handshake;
use Mrs\Ws\RateLimiter;

// --- EC + signature conversions (SPEC 8.3 pitfalls) ---
$signPair = EcKey::generate();
$sig = EcKey::signRaw('hello transcript', $signPair['private']);
check('ecdsa raw sig is 64 bytes', strlen($sig) === 64);
check('ecdsa verify raw', EcKey::verifyRaw(
    'hello transcript', $sig, $signPair['public_raw']
));
check('ecdsa verify rejects tamper', !EcKey::verifyRaw(
    'hello transcripu', $sig, $signPair['public_raw']
));
check('der round trip', EcKey::derToRaw(EcKey::rawToDer($sig)) === $sig);
$a = EcKey::generate();
$b = EcKey::generate();
check('ecdh both sides agree',
    EcKey::derive($b['public_raw'], $a['private'])
        === EcKey::derive($a['public_raw'], $b['private']));

// --- Frames: round trip, replay, gap, tamper, cross-session ---
$secret = random_bytes(32);
$th = random_bytes(32);
[$kC2s, $kS2c, $finC, $finS] = FrameCipher::deriveKeys($secret, $th);
$client = new FrameCipher($kC2s, $kS2c, $th, false);
$server = new FrameCipher($kS2c, $kC2s, $th, true);
$frame1 = $client->encrypt(FrameCipher::TYPE_REQUEST, '{"id":"1"}');
$got = $server->decrypt($frame1);
check('frame round trip', $got['plaintext'] === '{"id":"1"}'
    && $got['type'] === FrameCipher::TYPE_REQUEST);
checkThrows('frame replay rejected', fn () => $server->decrypt($frame1));
$frame2 = $client->encrypt(FrameCipher::TYPE_REQUEST, '{"id":"2"}');
$frame3 = $client->encrypt(FrameCipher::TYPE_REQUEST, '{"id":"3"}');
checkThrows('frame gap rejected', fn () => $server->decrypt($frame3));
check('frame in order ok', $server->decrypt($frame2)['plaintext'] === '{"id":"2"}');
$tampered = $frame3;
$tampered[15] = chr(ord($tampered[15]) ^ 1);
checkThrows('frame bit flip rejected', fn () => $server->decrypt($tampered));
check('frame after tamper still ok',
    $server->decrypt($frame3)['plaintext'] === '{"id":"3"}');
$otherTh = random_bytes(32);
[$oC2s, $oS2c] = FrameCipher::deriveKeys(random_bytes(32), $otherTh);
$otherServer = new FrameCipher($oS2c, $oC2s, $otherTh, true);
$client2 = new FrameCipher($kC2s, $kS2c, $th, false);
checkThrows('frame from other session rejected',
    fn () => $otherServer->decrypt(
        $client2->encrypt(FrameCipher::TYPE_REQUEST, 'x')
    ));

// --- Rate limiter ---
$limiter = new RateLimiter(20.0, 40.0);
$allowed = 0;
for ($i = 0; $i < 50; $i++) {
    if ($limiter->allow(1000.0)) {
        $allowed++;
    }
}
check('rate limiter burst 40', $allowed === 40);
check('rate limiter refills', $limiter->allow(1001.0));

// --- Full handshake against AuthService (SQLite from AuthTest) ---
$created2 = $users->createUser(
    0, 'manager1', 'manager password 123', 'manager', '127.0.0.1'
);
$login2 = $auth->login('manager1', 'manager password 123', '127.0.0.1', 'test');
check('handshake test login', $login2 !== null);
$ticket = $auth->issueWsTicket($login2['session_token']);
[$ticketId, $ticketSecret] = explode('.', (string) $ticket, 2);

$handshake = new Handshake($signPair['private'], $auth);
$challengeMsg = $handshake->challenge();
check('challenge type', ord($challengeMsg[0]) === 0x01);
$challenge = json_decode(substr($challengeMsg, 1), true);
$serverPub = base64_decode($challenge['server_pub'], true);
$serverRandom = base64_decode($challenge['server_random'], true);
check('challenge signature verifies', EcKey::verifyRaw(
    'mrs-v1 challenge' . $serverPub . $serverRandom,
    base64_decode($challenge['sig'], true),
    $signPair['public_raw']
));

$clientPair = EcKey::generate();
$clientRandom = random_bytes(32);
$transcript = $serverPub . $serverRandom
    . $clientPair['public_raw'] . $clientRandom;
$proof = hash_hmac(
    'sha256', $transcript, hash('sha256', $ticketSecret, true), true
);
$clientHello = chr(0x02) . (string) json_encode([
    'ticket_id' => $ticketId,
    'client_pub' => base64_encode($clientPair['public_raw']),
    'client_random' => base64_encode($clientRandom),
    'proof' => base64_encode($proof),
]);
$result = $handshake->handleClientHello($clientHello);
check('handshake session user', $result['session']['username'] === 'manager1');
check('server finished type', ord($result['reply'][0]) === 0x03);

// Client side derives same keys and finishes.
$ecdh = EcKey::derive($serverPub, $clientPair['private']);
$th2 = FrameCipher::transcriptHash(
    $serverPub, $serverRandom, $clientPair['public_raw'], $clientRandom
);
[$cKc2s, $cKs2c, $cFinC, $cFinS] = FrameCipher::deriveKeys($ecdh, $th2);
$serverFinished = json_decode(substr($result['reply'], 1), true);
check('server finished matches client derivation',
    hash_equals($cFinS, base64_decode($serverFinished['finished'], true)));
check('client finished verifies', Handshake::verifyClientFinished(
    (string) json_encode(['finished' => base64_encode($cFinC)]),
    $result['expected_finished']
));

// Ticket cannot be reused on a second handshake.
$handshake2 = new Handshake($signPair['private'], $auth);
$handshake2->challenge();
checkThrows('ticket reuse in handshake rejected',
    fn () => $handshake2->handleClientHello($clientHello));

// --- Dispatcher: whoami, forbidden, unknown, validation ---
$dispatcher = new Dispatcher();
$dispatcher->register('auth.whoami', [new AuthWhoami(), 'handle']);
$dispatcher->register('auth.reauth', [new AuthReauth(), 'handle']);
$ctx = new Context(
    $result['session'], '127.0.0.1', $db, $audit, $auth
);
$resp = json_decode($dispatcher->dispatch(
    $ctx, '{"id":"a","action":"auth.whoami","params":{}}', new RateLimiter()
), true);
check('dispatcher whoami', $resp['ok'] === true
    && $resp['data']['username'] === 'manager1');
$resp = json_decode($dispatcher->dispatch(
    $ctx, '{"id":"b","action":"payroll.run","params":{}}', new RateLimiter()
), true);
check('dispatcher unknown action', $resp['code'] === 'E_NOT_FOUND');
$resp = json_decode($dispatcher->dispatch(
    $ctx, '{"id":"c","action":"auth.whoami","params":{"x":1}}',
    new RateLimiter()
), true);
check('dispatcher validation', $resp['code'] === 'E_VALIDATION');
$resp = json_decode($dispatcher->dispatch(
    $ctx, 'not json', new RateLimiter()
), true);
check('dispatcher bad json', $resp['code'] === 'E_VALIDATION');
