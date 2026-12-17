<?php
declare(strict_types=1);

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\Password;
use Mrs\Domain\Audit;
use Mrs\Domain\AuthService;
use Mrs\Domain\UserService;
use Mrs\Security\Rbac;
use Mrs\Security\Totp;
use Mrs\Validation\Schema;
use Mrs\Validation\ValidationException;

// --- TOTP RFC 6238 test vector (secret "12345678901234567890") ---
check('totp rfc vector',
    Totp::codeAt('12345678901234567890', 59) === '287082');
check('totp base32', Totp::base32Encode('12345678901234567890')
    === 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
$secret = Totp::generateSecret();
$code = Totp::codeAt($secret, time());
$step = Totp::verify($secret, $code, time());
check('totp verify', $step !== null);
check('totp replay rejected',
    Totp::verify($secret, $code, time(), (int) $step) === null);
check('totp bad format rejected', Totp::verify($secret, '12345', time()) === null);

// --- RBAC matrix (SPEC 9) ---
check('viewer cannot create labour', !Rbac::allowed('viewer', 'labour.create'));
check('viewer can view labour docs action', Rbac::allowed('viewer', 'file.download'));
check('accountant can view companies for filters',
    Rbac::allowed('accountant', 'company.get')
    && Rbac::allowed('accountant', 'company.list')
    && Rbac::allowed('viewer', 'company.list'));
check('only admin changes companies',
    Rbac::allowed('admin', 'company.create')
    && !Rbac::allowed('manager', 'company.create')
    && !Rbac::allowed('manager', 'company.archive')
    && !Rbac::allowed('manager', 'company.update'));
check('company archive/update require reauth, create does not',
    Rbac::requiresReauth('company.archive')
    && Rbac::requiresReauth('company.update')
    && !Rbac::requiresReauth('company.create'));
check('accountant can create payment', Rbac::allowed('accountant', 'payment.create'));
check('manager cannot void payment', !Rbac::allowed('manager', 'payment.void'));
check('admin can void payment', Rbac::allowed('admin', 'payment.void'));
check('unknown action denied', !Rbac::allowed('admin', 'payroll.run'));
check('unknown role denied', !Rbac::allowed('superuser', 'labour.get'));
check('void requires reauth', Rbac::requiresReauth('payment.void'));
check('labour create no reauth', !Rbac::requiresReauth('labour.create'));

// --- Schema validation (SPEC 10) ---
$labourSchema = Schema::make([
    'full_name' => ['type' => 'name'],
    'country' => ['type' => 'country'],
    'passport' => ['type' => 'passport'],
    'eid' => ['type' => 'eid', 'nullable' => true],
    'site' => ['type' => 'site'],
]);
$valid = $labourSchema->validate([
    'full_name' => 'Ahmed Khan', 'country' => 'pk',
    'passport' => 'ab-1234567', 'eid' => null, 'site' => 'Site 4, Dubai',
]);
check('schema normalises country/passport',
    $valid['country'] === 'PK' && $valid['passport'] === 'AB1234567');
checkThrows('schema rejects unknown field', fn () => $labourSchema->validate([
    'full_name' => 'Ahmed Khan', 'country' => 'PK', 'passport' => 'AB1234567',
    'eid' => null, 'site' => 'Site 4', 'is_admin' => true,
]));
checkThrows('schema rejects bad eid', fn () => $labourSchema->validate([
    'full_name' => 'Ahmed Khan', 'country' => 'PK', 'passport' => 'AB1234567',
    'eid' => '12345', 'site' => 'Site 4',
]));
checkThrows('schema rejects sqli name', fn () => $labourSchema->validate([
    'full_name' => "' OR 1=1--", 'country' => 'PK',
    'passport' => 'AB1234567', 'eid' => null, 'site' => 'Site 4',
]));
$amount = Schema::make(['amount' => ['type' => 'amount']]);
check('amount to fils', $amount->validate(['amount' => '1234.5'])['amount'] === 123450);
checkThrows('amount zero rejected', fn () => $amount->validate(['amount' => '0']));
checkThrows('amount float rejected', fn () => $amount->validate(['amount' => 12.5]));

// --- Auth flow on SQLite (same SQL as MySQL paths) ---
$db = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$db->exec('CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    username TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL,
    totp_secret_enc BLOB NOT NULL, recovery_hashes_enc BLOB NOT NULL,
    role TEXT NOT NULL, status TEXT NOT NULL DEFAULT \'pending\',
    failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT NULL,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL)');
$db->exec('CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY, user_id INTEGER NOT NULL,
    csrf_hash BLOB NOT NULL, created_at TEXT NOT NULL,
    last_seen TEXT NOT NULL, expires_at TEXT NOT NULL,
    elevated_until TEXT NULL, ua_hash BLOB NOT NULL)');
$db->exec('CREATE TABLE ws_tickets (
    ticket_id BLOB PRIMARY KEY, ticket_hash BLOB NOT NULL,
    session_hash BLOB NOT NULL,
    expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0)');
$db->exec('CREATE TABLE enrolment_tokens (
    token_hash BLOB PRIMARY KEY, user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0)');
$db->exec('CREATE TABLE auth_throttle (
    throttle_key BLOB PRIMARY KEY, failures INTEGER NOT NULL DEFAULT 0,
    window_start TEXT NOT NULL, locked_until TEXT NULL)');
$db->exec('CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
    actor_id INTEGER NULL, action TEXT NOT NULL, entity_type TEXT NULL,
    entity_public_id BLOB NULL, ip_hash BLOB NOT NULL,
    outcome TEXT NOT NULL, prev_hash BLOB NOT NULL, row_hash BLOB NOT NULL)');
$db->exec('CREATE TABLE audit_chain_head (
    id INTEGER PRIMARY KEY, last_hash BLOB NOT NULL)');
$stmt = $db->prepare('INSERT INTO audit_chain_head (id, last_hash) VALUES (1, :h)');
$stmt->bindValue(':h', str_repeat("\0", 32), PDO::PARAM_LOB);
$stmt->execute();

$kms = new Kms([1 => random_bytes(32)], 1);
$fields = new FieldCipher($kms);
$audit = new Audit($db, $kms);
$passwords = new Password($kms);
$auth = new AuthService($db, $passwords, $fields, $audit);
$users = new UserService($db, $kms, $passwords, $fields, $audit);

$created = $users->createUser(
    0, 'admin1', 'correct horse battery', 'admin', '127.0.0.1'
);
check('user created active with password', strlen($created['public_id']) === 32);
check('wrong password generic fail',
    $auth->login('admin1', 'wrong password here', '127.0.0.1', 'test') === null);
check('unknown user generic fail',
    $auth->login('nosuchuser', 'whatever-password', '127.0.0.1', 'test') === null);
$login = $auth->login('admin1', 'correct horse battery', '127.0.0.1', 'test');
check('login username+password only succeeds', $login !== null);
check('reauth password only',
    $auth->reauth($login['session_token'], 'correct horse battery', '127.0.0.1'));
check('reauth wrong password rejected',
    !$auth->reauth($login['session_token'], 'wrong password here', '127.0.0.1'));
// Admin sets a new password directly; old one stops working.
check('admin reset sets password directly',
    $users->resetUser(0, $created['public_id'], 'brand new password 9',
        '127.0.0.1', $auth));
check('old password rejected after reset',
    $auth->login('admin1', 'correct horse battery', '127.0.0.1', 'test') === null);
$login = $auth->login('admin1', 'brand new password 9', '127.0.0.1', 'test');
check('login with reset password', $login !== null);

$session = $auth->validateSession($login['session_token']);
check('session validates', $session !== null && $session['role'] === 'admin');
check('csrf check', $auth->checkCsrf($login['session_token'], $login['csrf_token']));
check('bad csrf rejected', !$auth->checkCsrf($login['session_token'], 'nope'));

$ticket = $auth->issueWsTicket($login['session_token']);
check('ws ticket issued', is_string($ticket) && str_contains($ticket, '.'));
[$ticketId, $ticketSecret] = explode('.', (string) $ticket, 2);
$transcript = random_bytes(64);
$proof = hash_hmac('sha256', $transcript, hash('sha256', $ticketSecret, true), true);
check('ws ticket bad proof rejected',
    $auth->consumeWsTicketProof($ticketId, str_repeat("\0", 32), $transcript) === null);
$consumed = $auth->consumeWsTicketProof($ticketId, $proof, $transcript);
check('ws ticket consumed by proof',
    $consumed !== null && $consumed['username'] === 'admin1');
check('ws ticket reuse rejected',
    $auth->consumeWsTicketProof($ticketId, $proof, $transcript) === null);

$auth->logout($login['session_token'], '127.0.0.1');
check('session revoked on logout',
    $auth->validateSession($login['session_token']) === null);

// Audit chain intact, and tampering is detected.
check('audit chain verifies', $audit->verifyChain());
$db->exec("UPDATE audit_log SET action = 'auth.loginX' WHERE id = 1");
check('audit tamper detected', !$audit->verifyChain());
