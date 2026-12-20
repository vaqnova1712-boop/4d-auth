<?php

namespace Vaqnova\FourDAuth\Core;

/**
 * Storage used by FourD. Records are arrays with snake_case keys, the same columns as the SQL tables.
 * DatabaseStore (Laravel) and MemoryStore (tests) implement it; you can write your own.
 */
interface Store
{
    public function saveRegChallenge(string $userId, string $challenge, int $expiresAt): void;
    /** Return ['challenge' =>, 'expires_at' =>] and delete it, or null. */
    public function takeRegChallenge(string $userId, string $challenge): ?array;
    public function listCredentials(string $userId): array;
    public function getCredential(string $id): ?array;
    public function saveCredential(array $credential): void;
    public function updateSignCount(string $id, int $count): void;
    public function getSecret(string $userId): ?array;
    public function saveSecret(string $userId, string $hash): void;
    public function setSecretFails(string $userId, int $fails, ?int $lockedUntil): void;
    public function createTx(array $tx): void;
    public function getTx(string $id): ?array;
    /** Atomically move a pending transaction to approved. True only for the one caller that wins. */
    public function approveTx(string $id, array $data): bool;
    public function lastBlock(): ?array;
    /** Insert a ledger block; false if its index is already taken. */
    public function insertBlock(array $block): bool;
    public function listBlocks(): array;
}
