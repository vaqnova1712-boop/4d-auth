<?php

namespace Vaqnova\FourDAuth\Laravel;

use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\QueryException;
use Vaqnova\FourDAuth\Core\Store;

/** Store backed by Laravel's query builder. Works with MySQL, Postgres, SQLite and SQL Server. */
final class DatabaseStore implements Store
{
    public function __construct(private ConnectionInterface $db)
    {
    }

    private static function row(?object $r): ?array
    {
        return $r ? (array) $r : null;
    }

    private static function cred(?object $r): ?array
    {
        if (!$r) return null;
        $c = (array) $r;
        $c['alg'] = (int) $c['alg'];
        $c['sign_count'] = (int) $c['sign_count'];
        $c['created_at'] = (int) $c['created_at'];
        $c['transports'] = json_decode($c['transports'] ?: '[]', true) ?: [];
        return $c;
    }

    private static function tx(?object $r): ?array
    {
        if (!$r) return null;
        $t = (array) $r;
        foreach (['amount', 'issued_at', 'expires_at'] as $k) $t[$k] = (int) $t[$k];
        $t['currency'] = trim($t['currency']);
        return $t;
    }

    private static function block(?object $r): ?array
    {
        if (!$r) return null;
        $b = (array) $r;
        return ['index' => (int) $b['idx'], 'prev_hash' => $b['prev_hash'], 'approval_hash' => $b['approval_hash'],
            'tx_id' => $b['tx_id'], 'created_at' => (int) $b['created_at'], 'hash' => $b['hash']];
    }

    public function saveRegChallenge(string $userId, string $challenge, int $expiresAt): void
    {
        $this->db->table('fourd_reg_challenges')->updateOrInsert(['user_id' => $userId], ['challenge' => $challenge, 'expires_at' => $expiresAt]);
    }

    public function takeRegChallenge(string $userId, string $challenge): ?array
    {
        $q = fn () => $this->db->table('fourd_reg_challenges')->where('user_id', $userId)->where('challenge', $challenge);
        $row = $q()->first();
        if (!$row || $q()->delete() !== 1) return null;
        return ['challenge' => $row->challenge, 'expires_at' => (int) $row->expires_at];
    }

    public function listCredentials(string $userId): array
    {
        return $this->db->table('fourd_credentials')->where('user_id', $userId)->orderBy('created_at')->get()
            ->map(fn ($r) => self::cred($r))->all();
    }

    public function getCredential(string $id): ?array
    {
        return self::cred($this->db->table('fourd_credentials')->where('id', $id)->first());
    }

    public function saveCredential(array $c): void
    {
        $this->db->table('fourd_credentials')->insert([
            'id' => $c['id'], 'user_id' => $c['user_id'], 'public_key' => $c['public_key'], 'alg' => $c['alg'],
            'sign_count' => $c['sign_count'], 'transports' => json_encode($c['transports'] ?? []), 'created_at' => $c['created_at'],
        ]);
    }

    public function updateSignCount(string $id, int $count): void
    {
        $this->db->table('fourd_credentials')->where('id', $id)->update(['sign_count' => $count]);
    }

    public function getSecret(string $userId): ?array
    {
        $s = self::row($this->db->table('fourd_secrets')->where('user_id', $userId)->first());
        if (!$s) return null;
        return ['hash' => $s['hash'], 'fails' => (int) $s['fails'], 'locked_until' => $s['locked_until'] !== null ? (int) $s['locked_until'] : null];
    }

    public function saveSecret(string $userId, string $hash): void
    {
        $this->db->table('fourd_secrets')->updateOrInsert(['user_id' => $userId], ['hash' => $hash, 'fails' => 0, 'locked_until' => null]);
    }

    public function setSecretFails(string $userId, int $fails, ?int $lockedUntil): void
    {
        $this->db->table('fourd_secrets')->where('user_id', $userId)->update(['fails' => $fails, 'locked_until' => $lockedUntil]);
    }

    public function createTx(array $tx): void
    {
        $this->db->table('fourd_transactions')->insert([
            'id' => $tx['id'], 'user_id' => $tx['user_id'], 'payee' => $tx['payee'], 'amount' => $tx['amount'],
            'currency' => $tx['currency'], 'nonce' => $tx['nonce'], 'issued_at' => $tx['issued_at'],
            'expires_at' => $tx['expires_at'], 'status' => 'pending',
        ]);
    }

    public function getTx(string $id): ?array
    {
        return self::tx($this->db->table('fourd_transactions')->where('id', $id)->first());
    }

    public function approveTx(string $id, array $data): bool
    {
        return $this->db->table('fourd_transactions')->where('id', $id)->where('status', 'pending')
            ->update(array_merge($data, ['status' => 'approved'])) === 1;
    }

    public function lastBlock(): ?array
    {
        return self::block($this->db->table('fourd_ledger')->orderByDesc('idx')->first());
    }

    public function insertBlock(array $b): bool
    {
        try {
            $this->db->table('fourd_ledger')->insert([
                'idx' => $b['index'], 'prev_hash' => $b['prev_hash'], 'approval_hash' => $b['approval_hash'],
                'tx_id' => $b['tx_id'], 'created_at' => $b['created_at'], 'hash' => $b['hash'],
            ]);
            return true;
        } catch (QueryException) {
            return false;
        }
    }

    public function listBlocks(): array
    {
        return $this->db->table('fourd_ledger')->orderBy('idx')->get()->map(fn ($r) => self::block($r))->all();
    }
}
