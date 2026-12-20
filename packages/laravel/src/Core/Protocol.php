<?php

namespace Vaqnova\FourDAuth\Core;

/** Hashes and formats from PROTOCOL.md. Must stay byte-for-byte identical across languages. */
final class Protocol
{
    public const ZERO_HASH = '0000000000000000000000000000000000000000000000000000000000000000';
    public const GESTURE_PREFIX = '4dkey-v1|';
    private const STEP_RE = '/^(R(XY|XZ|XW|YZ|YW|ZW)[+-]|P[0-7]\.[0-3])$/';

    public static function b64u(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function fromB64u(string $s): string
    {
        $out = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
        if ($out === false) {
            throw new FourDException('bad_request', 'Invalid base64url value');
        }
        return $out;
    }

    public static function isB64u(mixed $s, int $max = 4096): bool
    {
        return is_string($s) && $s !== '' && strlen($s) <= $max && preg_match('/^[A-Za-z0-9_-]+$/', $s) === 1;
    }

    /** 32-byte binary challenge for a transaction. */
    public static function challengeFor(array $tx): string
    {
        $input = implode('|', [
            '4d-tx-v1',
            self::b64u((string) $tx['user_id']),
            self::b64u((string) $tx['payee']),
            (string) (int) $tx['amount'],
            (string) $tx['currency'],
            (string) (int) $tx['issued_at'],
            (string) $tx['nonce'],
        ]);
        return hash('sha256', $input, true);
    }

    public static function approvalHash(string $txId, string $challengeB64, string $authenticatorData, string $clientDataJSON, string $signature): string
    {
        return hash('sha256', "4d-approval-v1|{$txId}|{$challengeB64}|{$authenticatorData}|{$clientDataJSON}|{$signature}");
    }

    public static function blockHash(array $b): string
    {
        return hash('sha256', '4d-block-v1|' . (int) $b['index'] . '|' . $b['prev_hash'] . '|' . $b['approval_hash'] . '|' . $b['tx_id'] . '|' . (int) $b['created_at']);
    }

    /** Rules for a new 4D key: 6-12 steps, 2+ point taps, 1+ turn through W. */
    public static function validateGesture(mixed $value): array
    {
        if (!is_string($value) || !str_starts_with($value, self::GESTURE_PREFIX) || strlen($value) > 200) {
            return ['valid' => false, 'problems' => ['format']];
        }
        $parts = explode(',', substr($value, strlen(self::GESTURE_PREFIX)));
        foreach ($parts as $p) {
            if (preg_match(self::STEP_RE, $p) !== 1) {
                return ['valid' => false, 'problems' => ['format']];
            }
        }
        $taps = count(array_filter($parts, fn ($p) => $p[0] === 'P'));
        $wTurns = count(array_filter($parts, fn ($p) => $p[0] === 'R' && str_contains($p, 'W')));
        $problems = [];
        if (count($parts) < 6) $problems[] = 'too_short';
        if (count($parts) > 12) $problems[] = 'too_long';
        if ($taps < 2) $problems[] = 'need_two_taps';
        if ($wTurns < 1) $problems[] = 'need_w_turn';
        return ['valid' => $problems === [], 'problems' => $problems];
    }
}
