<?php

$appUrl = rtrim((string) env('APP_URL', 'http://localhost'), '/');

return [
    // Your domain, without scheme or port. Passkeys are bound to it.
    'rp_id' => env('FOURD_RP_ID', parse_url($appUrl, PHP_URL_HOST) ?: 'localhost'),

    // Name shown in the passkey prompt.
    'rp_name' => env('FOURD_RP_NAME', env('APP_NAME', 'Laravel')),

    // Exact origins allowed to sign, comma separated: "https://vaqnova.com,https://www.vaqnova.com"
    'origins' => array_values(array_filter(array_map(
        fn ($o) => rtrim(trim($o), '/'),
        explode(',', (string) env('FOURD_ORIGINS', $appUrl))
    ))),

    'tx_ttl_ms' => (int) env('FOURD_TX_TTL_MS', 60000),
    'max_fails' => (int) env('FOURD_MAX_FAILS', 5),
    'lock_ms' => (int) env('FOURD_LOCK_MS', 15 * 60 * 1000),

    // Database connection for the fourd_* tables. null = default connection.
    'connection' => env('FOURD_DB_CONNECTION'),

    // Routes: POST {prefix}/register-options, register-verify, pay-challenge, pay-approve
    'routes' => true,
    'prefix' => 'api/4d',
    // Session apps: ['web', 'auth'] (send the CSRF token). Token APIs: ['api', 'auth:sanctum'].
    'middleware' => ['web', 'auth'],
];
