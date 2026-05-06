<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/user_service.php';

start_secure_session();
require_login();

header('Content-Type: application/json; charset=utf-8');

$user = current_user();
$query = trim($_GET['q'] ?? '');

echo json_encode(search_users_for_recipients((int) $user['id'], $query, 10));
