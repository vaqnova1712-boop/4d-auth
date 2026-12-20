<?php

namespace Vaqnova\FourDAuth\Core;

/** In-memory store for tests. Data lives only for the current request or script. */
final class MemoryStore implements Store
{
    public array $reg = [];
    public array $creds = [];
    public array $secrets = [];
    public array $txs = [];
    public array $blocks = [];

    public function saveRegChallenge(string $userId, string $challenge, int $expiresAt): void
    {
        $this->reg[$userId] = ['challenge' => $challenge, 'expires_at' => $expiresAt];
    }

    public function takeRegChallenge(string $userId, string $challenge): ?array
    {
        $c = $this->reg[$userId] ?? null;
        if (!$c || $c['challenge'] !== $challenge) {
            return null;
        }
        unset($this->reg[$userId]);
        return $c;
    }

    public function listCredentials(string $userId): array
    {
        return array_values(array_filter($this->creds, fn ($c) => $c['user_id'] === $userId));
    }

    public function getCredential(string $id): ?array
    {
        return $this->creds[$id] ?? null;
    }

    public function saveCredential(array $credential): void
    {
        $this->creds[$credential['id']] = $credential;
    }

    public function updateSignCount(string $id, int $count): void
    {
        if (isset($this->creds[$id])) {
            $this->creds[$id]['sign_count'] = $count;
        }
    }

    public function getSecret(string $userId): ?array
    {
        return $this->secrets[$userId] ?? null;
    }

    public function saveSecret(string $userId, string $hash): void
    {
        $this->secrets[$userId] = ['hash' => $hash, 'fails' => 0, 'locked_until' => null];
    }

    public function setSecretFails(string $userId, int $fails, ?int $lockedUntil): void
    {
        if (isset($this->secrets[$userId])) {
            $this->secrets[$userId]['fails'] = $fails;
            $this->secrets[$userId]['locked_until'] = $lockedUntil;
        }
    }

    public function createTx(array $tx): void
    {
        $this->txs[$tx['id']] = $tx;
    }

    public function getTx(string $id): ?array
    {
        return $this->txs[$id] ?? null;
    }

    public function approveTx(string $id, array $data): bool
    {
        if (($this->txs[$id]['status'] ?? null) !== 'pending') {
            return false;
        }
        $this->txs[$id] = array_merge($this->txs[$id], $data, ['status' => 'approved']);
        return true;
    }

    public function lastBlock(): ?array
    {
        return $this->blocks ? $this->blocks[count($this->blocks) - 1] : null;
    }

    public function insertBlock(array $block): bool
    {
        if ((int) $block['index'] !== count($this->blocks) + 1) {
            return false;
        }
        $this->blocks[] = $block;
        return true;
    }

    public function listBlocks(): array
    {
        return $this->blocks;
    }
}
