<?php

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/user_service.php';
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
    run_expired_secret_cleanup_once();
}

function current_user()
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }

    $stmt = db()->prepare('SELECT id, username, email, public_key, created_at FROM users WHERE id = :id');
    $stmt->execute(['id' => (int) $_SESSION['user_id']]);
    $user = $stmt->fetch();

    return $user ?: null;
}

function require_login()
{
    if (current_user() === null) {
        flash('error', 'Devi effettuare il login per accedere a questa pagina.');
        redirect('login.php');
    }
}

function login_user($identity, $password)
{
    $user = find_user_for_login($identity);

    if (!$user || !password_verify($password, $user['password_hash'])) {
        return false;
    }

    $privateKey = decrypt_private_key_with_password((string) $user['encrypted_private_key'], $password);

    session_regenerate_id(true);
    $_SESSION['user_id'] = (int) $user['id'];
    $_SESSION['username'] = $user['username'];
    $_SESSION['private_key_pem'] = $privateKey;

    return true;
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
