<?php

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/secret_service.php';

function start_secure_session()
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');

    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'domain' => '',
        'secure' => $https,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();
    ensure_current_session_code();
    touch_session_code((string) $_SESSION['session_code'], (string) $_SESSION['session_crypto_secret']);
    run_expired_secret_cleanup_once();
}

function ensure_current_session_code()
{
    if (
        !empty($_SESSION['session_code'])
        && is_valid_session_code((string) $_SESSION['session_code'])
        && !empty($_SESSION['session_crypto_secret'])
    ) {
        return;
    }

    for ($i = 0; $i < 10; $i++) {
        $code = generate_visible_session_code();
        if (!session_code_exists($code)) {
            $_SESSION['session_code'] = $code;
            $_SESSION['session_crypto_secret'] = base64_encode(random_bytes(32));
            return;
        }
    }

    throw new Exception('Impossibile generare un codice sessione univoco.');
}

function current_user()
{
    return [
        'session_code' => (string) ($_SESSION['session_code'] ?? ''),
    ];
}

function require_login()
{
    if (empty($_SESSION['session_code'])) {
        ensure_current_session_code();
    }
}

function logout_user()
{
    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $params['path'], $params['domain'], $params['secure'], $params['httponly']);
    }

    session_destroy();
}

function generate_visible_session_code()
{
    $alphabet = SESSION_CODE_ALPHABET;
    $maxIndex = strlen($alphabet) - 1;
    $code = '';

    for ($i = 0; $i < SESSION_CODE_LENGTH; $i++) {
        $code .= $alphabet[random_int(0, $maxIndex)];
    }

    return $code;
}
