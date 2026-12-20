<?php

namespace Vaqnova\FourDAuth\Core;

final class FourDException extends \RuntimeException
{
    public const STATUS = [
        'unauthenticated' => 401,
        'bad_request' => 400,
        'no_challenge' => 400,
        'bad_client_data' => 400,
        'bad_authenticator_data' => 400,
        'bad_key' => 400,
        'weak_gesture' => 400,
        'unknown_tx' => 404,
        'tx_used' => 409,
        'tx_expired' => 410,
        'locked' => 423,
        'unknown_credential' => 403,
        'bad_signature' => 401,
        'wrong_gesture' => 401,
        'cloned_authenticator' => 403,
    ];

    public function __construct(public readonly string $errorCode, string $message = '', public readonly array $extra = [])
    {
        parent::__construct($message !== '' ? $message : $errorCode);
    }

    public function status(): int
    {
        return self::STATUS[$this->errorCode] ?? 400;
    }

    public function toArray(): array
    {
        return ['ok' => false, 'error' => $this->errorCode, 'message' => $this->getMessage()] + $this->extra;
    }
}
