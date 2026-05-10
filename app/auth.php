<?php

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/secret_service.php';

function is_production_environment()
{
    return APP_ENV === 'production';
}

function should_allow_insecure_http()
{
    return !is_production_environment() && ALLOW_INSECURE_HTTP;
}

function is_https_request()
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
        return true;
    }

    if ((string) ($_SERVER['SERVER_PORT'] ?? '') === '443') {
        return true;
    }

    if (TRUST_PROXY_HEADERS) {
        $forwardedProto = strtolower(trim((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')));
        if ($forwardedProto === 'https') {
            return true;
        }
    }

    return false;
}

function current_request_host()
{
    $host = trim((string) ($_SERVER['HTTP_HOST'] ?? 'localhost'));
    return $host !== '' ? $host : 'localhost';
}

function current_request_uri()
{
    $requestUri = (string) ($_SERVER['REQUEST_URI'] ?? '/');
    return $requestUri !== '' ? $requestUri : '/';
}

function current_base_url()
{
    return (is_https_request() ? 'https' : 'http') . '://' . current_request_host();
}

function enforce_https_if_required()
{
    if (should_allow_insecure_http() || is_https_request()) {
        return;
    }

    header('Location: https://' . current_request_host() . current_request_uri(), true, 302);
    exit;
}

function session_cookie_should_be_secure()
{
    return !should_allow_insecure_http();
}

function current_session_fingerprint()
{
    $userAgent = trim((string) ($_SERVER['HTTP_USER_AGENT'] ?? 'unknown-browser'));
    $normalizedUserAgent = strtolower(preg_replace('/\s+/', ' ', $userAgent) ?? 'unknown-browser');

    return hash('sha256', $normalizedUserAgent);
}

function handle_invalid_session_fingerprint()
{
    logout_user();
    redirect('index.php');
}

function start_secure_session()
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    enforce_https_if_required();

    $secureCookie = session_cookie_should_be_secure();

    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    ini_set('session.cookie_httponly', '1');
    ini_set('session.cookie_samesite', 'Lax');
    ini_set('session.cookie_secure', $secureCookie ? '1' : '0');
    ini_set('session.sid_length', '48');
    ini_set('session.sid_bits_per_character', '6');

    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'domain' => '',
        'secure' => $secureCookie,
        'httponly' => true,
        'samesite' => 'Lax',
    ]);

    session_start();

    if (empty($_SESSION['session_initialized'])) {
        session_regenerate_id(true);
        $_SESSION['session_initialized'] = true;
    }

    $currentFingerprint = current_session_fingerprint();
    if (empty($_SESSION['fingerprint'])) {
        $_SESSION['fingerprint'] = $currentFingerprint;
    } elseif (!hash_equals((string) $_SESSION['fingerprint'], $currentFingerprint)) {
        handle_invalid_session_fingerprint();
    }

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
        && is_session_code_active((string) $_SESSION['session_code'])
    ) {
        return;
    }

    $previousSessionCode = (string) ($_SESSION['session_code'] ?? '');
    if ($previousSessionCode !== '') {
        delete_session_code($previousSessionCode);
    }

    for ($i = 0; $i < 10; $i++) {
        $code = generate_visible_session_code();
        if (!session_code_exists($code)) {
            session_regenerate_id(true);
            $_SESSION['session_code'] = $code;
            $_SESSION['session_crypto_secret'] = base64_encode(random_bytes(32));
            $_SESSION['session_code_issued_at'] = time();
            $_SESSION['fingerprint'] = current_session_fingerprint();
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
    $sessionCode = (string) ($_SESSION['session_code'] ?? '');
    if ($sessionCode !== '') {
        delete_session_code($sessionCode);
    }

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires' => time() - 42000,
            'path' => $params['path'] ?? '/',
            'domain' => $params['domain'] ?? '',
            'secure' => (bool) ($params['secure'] ?? false),
            'httponly' => (bool) ($params['httponly'] ?? true),
            'samesite' => $params['samesite'] ?? 'Lax',
        ]);
    }

    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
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
