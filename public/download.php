<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/audit.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

$user = current_user();
$secretId = max(0, (int) ($_GET['id'] ?? 0));

$secret = find_secret_by_id($secretId);

if (!$secret) {
    flash('error', 'Secret non trovato.');
    redirect('dashboard.php');
}

$recipient = find_secret_recipient_relation($secretId, (int) $user['id']);

if (!$recipient) {
    log_action((int) $user['id'], 'unauthorized_download', 'Tentativo su secret #' . $secretId);
    flash('error', 'Non sei autorizzato a scaricare questo secret.');
    redirect('dashboard.php');
}

if (!is_secret_available($secret)) {
    log_action((int) $user['id'], 'blocked_download', 'Secret #' . $secretId . ' non disponibile: ' . secret_status($secret));
    flash('error', 'Secret non disponibile: ' . secret_status($secret));
    redirect('view_secret.php?id=' . $secretId);
}

if (empty($_SESSION['private_key_pem'])) {
    flash('error', 'Sessione crittografica scaduta. Effettua nuovamente il login.');
    redirect('login.php');
}

try {
    $plaintext = decrypt_secret_payload_for_recipient($secret, $recipient, (string) $_SESSION['private_key_pem']);
    mark_secret_download_opened($secretId, (int) $recipient['id']);

    log_action((int) $user['id'], 'download', 'Download secret #' . $secretId);

    $safeName = str_replace(['"', "\r", "\n"], '', (string) $secret['original_name']);
    header('Content-Type: ' . $secret['mime_type']);
    header('Content-Length: ' . strlen($plaintext));
    header('X-Content-Type-Options: nosniff');
    if ($secret['type'] === 'text') {
        header('Content-Disposition: inline; filename="' . $safeName . '"');
    } else {
        header('Content-Disposition: attachment; filename="' . $safeName . '"');
    }
    echo $plaintext;
    exit;
} catch (Exception $exception) {
    log_action((int) $user['id'], 'download_error', 'Secret #' . $secretId . ': ' . $exception->getMessage());
    flash('error', 'Download non riuscito: ' . $exception->getMessage());
    redirect('view_secret.php?id=' . $secretId);
}
