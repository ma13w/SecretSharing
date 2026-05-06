<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/audit.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    redirect('dashboard.php');
}

if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
    flash('error', 'Token CSRF non valido.');
    redirect('dashboard.php');
}

$user = current_user();
$secretId = max(0, (int) ($_POST['id'] ?? 0));

$secret = find_secret_owner_by_id($secretId);

if (!$secret) {
    flash('error', 'Secret non trovato.');
    redirect('dashboard.php');
}

if ((int) $secret['owner_id'] !== (int) $user['id']) {
    log_action((int) $user['id'], 'unauthorized_revoke', 'Tentativo su secret #' . $secretId);
    flash('error', 'Solo il proprietario puo revocare il secret.');
    redirect('view_secret.php?id=' . $secretId);
}

revoke_secret_by_owner($secretId, (int) $user['id']);

log_action((int) $user['id'], 'revoke', 'Secret #' . $secretId . ' revocato');
flash('success', 'Secret revocato. I destinatari non potranno piu scaricarlo.');
redirect('view_secret.php?id=' . $secretId);
