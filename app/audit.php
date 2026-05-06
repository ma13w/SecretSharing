<?php

require_once __DIR__ . '/db.php';

function log_action($userId, $action, $details = '')
{
    $stmt = db()->prepare(
        'INSERT INTO audit_logs (user_id, action, ip_address, user_agent, details)
         VALUES (:user_id, :action, :ip_address, :user_agent, :details)'
    );

    $stmt->execute([
        'user_id' => $userId,
        'action' => $action,
        'ip_address' => $_SERVER['REMOTE_ADDR'] ?? 'CLI',
        'user_agent' => substr($_SERVER['HTTP_USER_AGENT'] ?? 'Unknown', 0, 255),
        'details' => $details,
    ]);
}
