<?php

namespace Vaqnova\FourDAuth\Core;

/** Minimal WebAuthn checks for 4D Auth: ES256 and RS256 passkeys, attestation "none". */
final class WebAuthn
{
    public static function readClientData(mixed $b64): array
    {
        if (!Protocol::isB64u($b64, 8192)) {
            throw new FourDException('bad_client_data', 'clientDataJSON is missing or not base64url');
        }
        $cd = json_decode(Protocol::fromB64u($b64), true);
        if (!is_array($cd)) {
            throw new FourDException('bad_client_data', 'clientDataJSON is not valid JSON');
        }
        return $cd;
    }

    public static function checkClientData(array $cd, string $type, string $challenge, array $origins): void
    {
        if (($cd['type'] ?? null) !== $type) {
            throw new FourDException('bad_client_data', "Expected a {$type} ceremony");
        }
        if (!is_string($cd['challenge'] ?? null) || !hash_equals($challenge, $cd['challenge'])) {
            throw new FourDException('bad_client_data', 'The signed challenge does not match this request');
        }
        if (!in_array($cd['origin'] ?? null, $origins, true)) {
            throw new FourDException('bad_client_data', 'Origin not allowed');
        }
        if (($cd['crossOrigin'] ?? false) === true) {
            throw new FourDException('bad_client_data', 'Cross-origin requests are not allowed');
        }
    }

    public static function parseAuthData(mixed $b64, string $rpId): array
    {
        if (!Protocol::isB64u($b64, 8192)) {
            throw new FourDException('bad_authenticator_data', 'authenticatorData is missing');
        }
        $ad = Protocol::fromB64u($b64);
        if (strlen($ad) < 37) {
            throw new FourDException('bad_authenticator_data', 'authenticatorData is too short');
        }
        if (!hash_equals(hash('sha256', $rpId, true), substr($ad, 0, 32))) {
            throw new FourDException('bad_authenticator_data', 'RP ID does not match');
        }
        $flags = ord($ad[32]);
        if (!($flags & 0x01)) {
            throw new FourDException('bad_authenticator_data', 'User presence is missing');
        }
        if (!($flags & 0x04)) {
            throw new FourDException('bad_authenticator_data', 'User verification is missing');
        }
        return ['flags' => $flags, 'sign_count' => unpack('N', substr($ad, 33, 4))[1]];
    }

    /** @return \OpenSSLAsymmetricKey */
    public static function importKey(mixed $spkiB64, mixed $alg)
    {
        if (!Protocol::isB64u($spkiB64)) {
            throw new FourDException('bad_key', 'Public key is missing');
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode(Protocol::fromB64u($spkiB64)), 64, "\n") . "-----END PUBLIC KEY-----\n";
        $key = openssl_pkey_get_public($pem);
        if ($key === false) {
            throw new FourDException('bad_key', 'Public key is not valid SPKI');
        }
        $d = openssl_pkey_get_details($key);
        if ($alg === -7) {
            if (($d['type'] ?? null) !== OPENSSL_KEYTYPE_EC || ($d['ec']['curve_name'] ?? '') !== 'prime256v1') {
                throw new FourDException('bad_key', 'ES256 needs a P-256 key');
            }
        } elseif ($alg === -257) {
            if (($d['type'] ?? null) !== OPENSSL_KEYTYPE_RSA || ($d['bits'] ?? 0) < 2048) {
                throw new FourDException('bad_key', 'RS256 needs an RSA key of 2048 bits or more');
            }
        } else {
            throw new FourDException('bad_key', 'Only ES256 (-7) and RS256 (-257) passkeys are supported');
        }
        return $key;
    }

    public static function verifySignature(string $publicKey, int $alg, string $authenticatorData, string $clientDataJSON, mixed $signature): void
    {
        $key = self::importKey($publicKey, $alg);
        if (!Protocol::isB64u($signature, 2048)) {
            throw new FourDException('bad_signature', 'Signature is missing');
        }
        $data = Protocol::fromB64u($authenticatorData) . hash('sha256', Protocol::fromB64u($clientDataJSON), true);
        if (openssl_verify($data, Protocol::fromB64u($signature), $key, OPENSSL_ALGO_SHA256) !== 1) {
            throw new FourDException('bad_signature', 'Passkey signature does not verify');
        }
    }
}
