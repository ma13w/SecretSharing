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

$publicKey = trim((string) ($_POST['public_key'] ?? ''));
if ($publicKey === '') {
    http_response_code(422);
    echo json_encode(['error' => 'Chiave pubblica mancante.']);
    exit;
}

$saved = update_session_public_key((string) ($_SESSION['session_code'] ?? ''), $publicKey);
if (!$saved) {
    http_response_code(409);
    echo json_encode(['error' => 'Sessione non attiva.']);
    exit;
}

echo json_encode(['ok' => true]);
