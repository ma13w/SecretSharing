<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

$user = current_user();
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect('dashboard.php');
}

if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
    flash('error', 'Token CSRF non valido.');
    redirect('dashboard.php');
}

$secretId = max(0, (int) ($_POST['id'] ?? 0));

$secret = find_secret_by_id($secretId);
if (!$secret) {
    flash('error', 'Secret non trovato.');
    redirect('dashboard.php');
}

$recipient = find_secret_recipient_relation($secretId, (string) $user['session_code']);
if (!$recipient) {
    flash('error', 'Non sei autorizzato a visualizzare questo secret.');
    redirect('dashboard.php');
}

if (!is_secret_available($secret)) {
    flash('error', 'Secret non disponibile: ' . secret_status($secret));
    redirect('view_secret.php?id=' . $secretId);
}

try {
    $recipientCryptoSecret = (string) ($_SESSION['session_crypto_secret'] ?? '');
    if ($recipientCryptoSecret === '') {
        throw new Exception('Sessione non valida: segreto crittografico assente.');
    }

    $plaintext = decrypt_secret_payload_for_recipient($secret, $recipient, $recipientCryptoSecret);
    mark_secret_download_opened($secretId, (int) $recipient['id']);

    header('Content-Type: text/plain; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    echo $plaintext;
    exit;
} catch (Exception $exception) {
    flash('error', 'Download non riuscito: ' . $exception->getMessage());
    redirect('view_secret.php?id=' . $secretId);
}
