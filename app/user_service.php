<?php

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/crypto.php';

function find_user_for_login($identity)
{
    $stmt = db()->prepare(
        'SELECT id, username, email, password_hash, encrypted_private_key
         FROM users
         WHERE username = :username_identity OR email = :email_identity
         LIMIT 1'
    );
    $stmt->execute([
        'username_identity' => $identity,
        'email_identity' => $identity,
    ]);

    return $stmt->fetch() ?: null;
}

function validate_registration_input($username, $email, $password)
{
    if (!preg_match('/^[a-zA-Z0-9_]{3,50}$/', $username)) {
        return 'Username non valido: usa 3-50 caratteri, lettere, numeri o underscore.';
    }

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return 'Email non valida.';
    }

    if (strlen($password) < 8) {
        return 'La password deve avere almeno 8 caratteri.';
    }

    if (!defined('PASSWORD_ARGON2ID')) {
        return 'Questa installazione PHP non supporta PASSWORD_ARGON2ID.';
    }

    return null;
}

function register_user_account($username, $email, $password)
{
    $keys = generate_key_pair();
    $encryptedPrivateKey = encrypt_private_key_with_password($keys['private_key'], $password);
    $passwordHash = password_hash($password, PASSWORD_ARGON2ID);

    if ($passwordHash === false) {
        throw new Exception('Impossibile generare l\'hash della password.');
    }

    $stmt = db()->prepare(
        'INSERT INTO users (username, email, password_hash, public_key, encrypted_private_key)
         VALUES (:username, :email, :password_hash, :public_key, :encrypted_private_key)'
    );
    $stmt->execute([
        'username' => $username,
        'email' => $email,
        'password_hash' => $passwordHash,
        'public_key' => $keys['public_key'],
        'encrypted_private_key' => $encryptedPrivateKey,
    ]);

    return (int) db()->lastInsertId();
}

function search_users_for_recipients($currentUserId, $query, $limit = 10)
{
    if (strlen($query) < 2) {
        return [];
    }

    $stmt = db()->prepare(
        'SELECT id, username, email
         FROM users
         WHERE id != :current_user_id
           AND (username LIKE :username_query OR email LIKE :email_query)
         ORDER BY username
         LIMIT :limit'
    );
    $stmt->bindValue(':current_user_id', (int) $currentUserId, PDO::PARAM_INT);
    $stmt->bindValue(':username_query', '%' . $query . '%', PDO::PARAM_STR);
    $stmt->bindValue(':email_query', '%' . $query . '%', PDO::PARAM_STR);
    $stmt->bindValue(':limit', (int) $limit, PDO::PARAM_INT);
    $stmt->execute();

    return $stmt->fetchAll();
}

function find_public_keys_by_user_ids(array $userIds)
{
    $normalizedIds = [];
    foreach ($userIds as $userId) {
        $userId = (int) $userId;
        if ($userId > 0 && !in_array($userId, $normalizedIds, true)) {
            $normalizedIds[] = $userId;
        }
    }

    if (!$normalizedIds) {
        return [];
    }

    $placeholders = implode(',', array_fill(0, count($normalizedIds), '?'));
    $stmt = db()->prepare("SELECT id, public_key FROM users WHERE id IN ($placeholders)");
    $stmt->execute($normalizedIds);

    $publicKeys = [];
    foreach ($stmt->fetchAll() as $row) {
        $publicKeys[(int) $row['id']] = $row['public_key'];
    }

    return $publicKeys;
}
