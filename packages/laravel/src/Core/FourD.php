<?php

namespace Vaqnova\FourDAuth\Core;

/**
 * 4D Auth server core. Implements PROTOCOL.md on top of any Store.
 * Framework-free: the Laravel layer only wires it to routes, the database and events.
 *
 * $user arguments are arrays with 'id' and optionally 'name' and 'display_name'.
 */
final class FourD
{
    private const ACTIONS = [
        'register-options' => 'registerOptions',
        'register-verify' => 'registerVerify',
        'pay-challenge' => 'payChallenge',
        'pay-approve' => 'payApprove',
    ];

    private string $rpName;
    /** @var \Closure(): int */
    private \Closure $now;

    public function __construct(
        private string $rpId,
        private array $origins,
        private Store $store,
        ?string $rpName = null,
        private int $txTtlMs = 60000,
        private int $maxFails = 5,
        private int $lockMs = 900000,
        ?\Closure $now = null,
        private ?\Closure $onApproved = null,
    ) {
        if ($rpId === '' || $origins === []) {
            throw new \InvalidArgumentException('FourD needs rpId and origins');
        }
        $this->rpName = $rpName ?: $rpId;
        $this->now = $now ?? fn (): int => (int) floor(microtime(true) * 1000);
    }

    private function now(): int
    {
        return ($this->now)();
    }

    public static function hashGesture(string $gesture): string
    {
        return password_hash($gesture, PASSWORD_ARGON2ID, ['memory_cost' => 19456, 'time_cost' => 2, 'threads' => 1]);
    }

    private function checkGesture(string $userId, array $secret, mixed $gesture): void
    {
        if (!empty($secret['locked_until']) && $secret['locked_until'] > $this->now()) {
            throw new FourDException('locked', 'Too many wrong 4D keys. Try again later.', ['lockedUntil' => (int) $secret['locked_until']]);
        }
        $ok = is_string($gesture) && strlen($gesture) <= 200 && password_verify($gesture, $secret['hash']);
        if (!$ok) {
            $fails = (int) ($secret['fails'] ?? 0) + 1;
            if ($fails >= $this->maxFails) {
                $lockedUntil = $this->now() + $this->lockMs;
                $this->store->setSecretFails($userId, 0, $lockedUntil);
                throw new FourDException('locked', 'Too many wrong 4D keys. Try again later.', ['lockedUntil' => $lockedUntil]);
            }
            $this->store->setSecretFails($userId, $fails, null);
            throw new FourDException('wrong_gesture', 'Wrong 4D key.', ['remaining' => $this->maxFails - $fails]);
        }
        if (!empty($secret['fails']) || !empty($secret['locked_until'])) {
            $this->store->setSecretFails($userId, 0, null);
        }
    }

    private static function uuid(): string
    {
        $b = random_bytes(16);
        $b[6] = chr((ord($b[6]) & 0x0f) | 0x40);
        $b[8] = chr((ord($b[8]) & 0x3f) | 0x80);
        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($b), 4));
    }

    public function registerOptions(array $user): array
    {
        $userId = (string) $user['id'];
        $challenge = Protocol::b64u(random_bytes(32));
        $this->store->saveRegChallenge($userId, $challenge, $this->now() + 300000);
        $name = $user['name'] ?? $userId;
        return [
            'publicKey' => [
                'challenge' => $challenge,
                'rp' => ['id' => $this->rpId, 'name' => $this->rpName],
                'user' => ['id' => Protocol::b64u($userId), 'name' => $name, 'displayName' => $user['display_name'] ?? $name],
                'pubKeyCredParams' => [['type' => 'public-key', 'alg' => -7], ['type' => 'public-key', 'alg' => -257]],
                'authenticatorSelection' => ['residentKey' => 'preferred', 'userVerification' => 'required'],
                'attestation' => 'none',
                'excludeCredentials' => array_map(fn ($c) => ['type' => 'public-key', 'id' => $c['id']], $this->store->listCredentials($userId)),
                'timeout' => 60000,
            ],
        ];
    }

    public function registerVerify(array $user, array $body): array
    {
        $userId = (string) $user['id'];
        $cred = is_array($body['credential'] ?? null) ? $body['credential'] : [];
        $r = is_array($cred['response'] ?? null) ? $cred['response'] : [];
        if (!Protocol::isB64u($cred['id'] ?? null, 512) || (!empty($cred['rawId']) && $cred['rawId'] !== $cred['id']) || !is_int($r['publicKeyAlgorithm'] ?? null)) {
            throw new FourDException('bad_request', 'credential is missing or malformed');
        }
        $cd = WebAuthn::readClientData($r['clientDataJSON'] ?? null);
        $reg = is_string($cd['challenge'] ?? null) ? $this->store->takeRegChallenge($userId, $cd['challenge']) : null;
        if (!$reg || (int) $reg['expires_at'] < $this->now()) {
            throw new FourDException('no_challenge', 'Registration challenge is missing or expired. Start again.');
        }
        WebAuthn::checkClientData($cd, 'webauthn.create', $reg['challenge'], $this->origins);
        WebAuthn::parseAuthData($r['authenticatorData'] ?? null, $this->rpId);
        WebAuthn::importKey($r['publicKey'] ?? null, $r['publicKeyAlgorithm']);
        if ($this->store->getCredential($cred['id'])) {
            throw new FourDException('bad_request', 'This passkey is already registered');
        }

        $gesture = $body['gesture'] ?? null;
        $secret = $this->store->getSecret($userId);
        if (!$secret) {
            $v = Protocol::validateGesture($gesture);
            if (!$v['valid']) {
                throw new FourDException('weak_gesture', '4D key needs 6-12 steps, 2 point taps and a turn through W.', ['problems' => $v['problems']]);
            }
            $this->store->saveSecret($userId, self::hashGesture($gesture));
        } else {
            $this->checkGesture($userId, $secret, $gesture);
        }

        $transports = is_array($r['transports'] ?? null) ? array_map('strval', array_slice($r['transports'], 0, 8)) : [];
        $this->store->saveCredential([
            'id' => $cred['id'],
            'user_id' => $userId,
            'public_key' => $r['publicKey'],
            'alg' => $r['publicKeyAlgorithm'],
            'sign_count' => 0,
            'transports' => $transports,
            'created_at' => $this->now(),
        ]);
        return ['credentialId' => $cred['id']];
    }

    public function payChallenge(array $user, array $body): array
    {
        $userId = (string) $user['id'];
        $payee = is_string($body['payee'] ?? null) ? trim($body['payee']) : '';
        $amount = $body['amount'] ?? null;
        $currency = $body['currency'] ?? 'INR';
        if ($payee === '' || mb_strlen($payee) > 120) {
            throw new FourDException('bad_request', 'payee must be 1-120 characters');
        }
        if (!is_int($amount) || $amount <= 0 || $amount > 9007199254740991) {
            throw new FourDException('bad_request', 'amount must be a positive whole number in minor units (paise, cents)');
        }
        if (!is_string($currency) || preg_match('/^[A-Z]{3}$/', $currency) !== 1) {
            throw new FourDException('bad_request', 'currency must be 3 capital letters');
        }
        $creds = $this->store->listCredentials($userId);
        if (!$creds) {
            throw new FourDException('unknown_credential', 'Register a passkey and 4D key first');
        }
        $issuedAt = $this->now();
        $tx = [
            'id' => self::uuid(),
            'user_id' => $userId,
            'payee' => $payee,
            'amount' => $amount,
            'currency' => $currency,
            'nonce' => bin2hex(random_bytes(16)),
            'issued_at' => $issuedAt,
            'expires_at' => $issuedAt + $this->txTtlMs,
            'status' => 'pending',
        ];
        $this->store->createTx($tx);
        $ch = Protocol::challengeFor($tx);
        return [
            'txId' => $tx['id'],
            'poseSeed' => bin2hex($ch),
            'expiresAt' => $tx['expires_at'],
            'publicKey' => [
                'challenge' => Protocol::b64u($ch),
                'rpId' => $this->rpId,
                'allowCredentials' => array_map(fn ($c) => !empty($c['transports'])
                    ? ['type' => 'public-key', 'id' => $c['id'], 'transports' => $c['transports']]
                    : ['type' => 'public-key', 'id' => $c['id']], $creds),
                'userVerification' => 'required',
                'timeout' => $this->txTtlMs,
            ],
        ];
    }

    public function payApprove(array $user, array $body): array
    {
        $userId = (string) $user['id'];
        $txId = $body['txId'] ?? null;
        $cred = is_array($body['credential'] ?? null) ? $body['credential'] : [];
        $r = is_array($cred['response'] ?? null) ? $cred['response'] : [];
        if (!is_string($txId) || !Protocol::isB64u($cred['id'] ?? null, 512) || !$r) {
            throw new FourDException('bad_request', 'txId and credential are required');
        }

        $tx = $this->store->getTx($txId);
        if (!$tx || (string) $tx['user_id'] !== $userId) {
            throw new FourDException('unknown_tx', 'Payment request not found');
        }
        if ($tx['status'] !== 'pending') {
            throw new FourDException('tx_used', 'This payment was already approved');
        }
        if ($this->now() > (int) $tx['expires_at']) {
            throw new FourDException('tx_expired', 'This payment challenge expired. Start the payment again.');
        }

        $secret = $this->store->getSecret($userId);
        if (!$secret) {
            throw new FourDException('unknown_credential', 'No 4D key registered');
        }
        if (!empty($secret['locked_until']) && $secret['locked_until'] > $this->now()) {
            throw new FourDException('locked', 'Too many wrong 4D keys. Try again later.', ['lockedUntil' => (int) $secret['locked_until']]);
        }

        $stored = $this->store->getCredential($cred['id']);
        if (!$stored || (string) $stored['user_id'] !== $userId) {
            throw new FourDException('unknown_credential', 'This passkey is not registered to you');
        }

        $challengeB64 = Protocol::b64u(Protocol::challengeFor($tx));
        WebAuthn::checkClientData(WebAuthn::readClientData($r['clientDataJSON'] ?? null), 'webauthn.get', $challengeB64, $this->origins);
        $signCount = WebAuthn::parseAuthData($r['authenticatorData'] ?? null, $this->rpId)['sign_count'];
        WebAuthn::verifySignature($stored['public_key'], (int) $stored['alg'], $r['authenticatorData'], $r['clientDataJSON'], $r['signature'] ?? null);

        $this->checkGesture($userId, $secret, $body['gesture'] ?? null);

        $prev = (int) ($stored['sign_count'] ?? 0);
        if (($signCount !== 0 || $prev !== 0) && $signCount <= $prev) {
            throw new FourDException('cloned_authenticator', 'Passkey counter went backwards; it may be cloned');
        }
        if ($signCount !== $prev) {
            $this->store->updateSignCount($stored['id'], $signCount);
        }

        $aHash = Protocol::approvalHash($tx['id'], $challengeB64, $r['authenticatorData'], $r['clientDataJSON'], $r['signature']);
        $won = $this->store->approveTx($tx['id'], [
            'approved_at' => $this->now(),
            'credential_id' => $stored['id'],
            'client_data_json' => $r['clientDataJSON'],
            'authenticator_data' => $r['authenticatorData'],
            'signature' => $r['signature'],
            'approval_hash' => $aHash,
        ]);
        if (!$won) {
            throw new FourDException('tx_used', 'This payment was already approved');
        }
        $block = $this->appendBlock($aHash, $tx['id']);
        if ($this->onApproved) {
            ($this->onApproved)(array_merge($tx, ['status' => 'approved', 'approval_hash' => $aHash, 'ledger_index' => $block['index']]));
        }
        return ['txId' => $tx['id'], 'ledgerIndex' => $block['index'], 'approvalHash' => $aHash];
    }

    private function appendBlock(string $aHash, string $txId): array
    {
        for ($i = 0; $i < 8; $i++) {
            $last = $this->store->lastBlock();
            $b = [
                'index' => $last ? (int) $last['index'] + 1 : 1,
                'prev_hash' => $last ? $last['hash'] : Protocol::ZERO_HASH,
                'approval_hash' => $aHash,
                'tx_id' => $txId,
                'created_at' => $this->now(),
            ];
            $b['hash'] = Protocol::blockHash($b);
            if ($this->store->insertBlock($b)) {
                return $b;
            }
        }
        throw new \RuntimeException('Could not append a ledger block after 8 tries');
    }

    public function verifyLedger(): array
    {
        $bad = [];
        $prev = Protocol::ZERO_HASH;
        $blocks = $this->store->listBlocks();
        foreach ($blocks as $k => $b) {
            $good = (int) $b['index'] === $k + 1 && $b['prev_hash'] === $prev && Protocol::blockHash($b) === $b['hash'];
            $tx = $this->store->getTx($b['tx_id']);
            if (!$tx || $tx['status'] !== 'approved') {
                $good = false;
            } elseif (Protocol::approvalHash($tx['id'], Protocol::b64u(Protocol::challengeFor($tx)), (string) $tx['authenticator_data'], (string) $tx['client_data_json'], (string) $tx['signature']) !== $b['approval_hash']) {
                $good = false;
            }
            if (!$good) {
                $bad[] = (int) $b['index'];
            }
            $prev = $b['hash'];
        }
        return ['ok' => $bad === [], 'blocks' => count($blocks), 'bad' => $bad];
    }

    /** Run one endpoint. Returns [httpStatus, array]. Use from any PHP framework. */
    public function handle(string $action, ?array $user, mixed $body): array
    {
        $method = self::ACTIONS[$action] ?? null;
        if (!$method) {
            return [404, ['ok' => false, 'error' => 'not_found', 'message' => 'Unknown 4D Auth action']];
        }
        try {
            if (!$user || !isset($user['id'])) {
                throw new FourDException('unauthenticated', 'Sign in first');
            }
            if ($body !== null && !is_array($body)) {
                throw new FourDException('bad_request', 'Body must be a JSON object');
            }
            $out = $method === 'registerOptions' ? $this->registerOptions($user) : $this->$method($user, $body ?? []);
            return [200, ['ok' => true] + $out];
        } catch (FourDException $e) {
            return [$e->status(), $e->toArray()];
        }
    }
}
