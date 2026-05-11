<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

header('Content-Type: application/json; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Metodo non consentito.']);
    exit;
}

if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
    http_response_code(403);
    echo json_encode(['error' => 'Token CSRF non valido.']);
    exit;
}

$recipientCodes = selected_recipient_codes_from_post();
if (!$recipientCodes) {
    http_response_code(422);
    echo json_encode(['error' => 'Nessun destinatario valido.']);
    exit;
}

echo json_encode([
    'keys' => find_active_public_keys_by_codes($recipientCodes),
], JSON_UNESCAPED_SLASHES);
