<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/audit.php';

start_secure_session();
$userId = $_SESSION['user_id'] ?? null;
if ($userId !== null) {
    log_action((int) $userId, 'logout', 'Logout utente');
}
logout_user();
redirect('index.php');

