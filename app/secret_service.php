<?php

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/crypto.php';
require_once __DIR__ . '/helpers.php';
require_once __DIR__ . '/upload_security.php';
require_once __DIR__ . '/user_service.php';

function delete_encrypted_secret_file($storedName)
{
    $storedName = basename((string) $storedName);
    if ($storedName === '') {
        return false;
    }

    $storedPath = ENCRYPTED_FILES_PATH . DIRECTORY_SEPARATOR . $storedName;
    if (!is_file($storedPath)) {
        return false;
    }

    return @unlink($storedPath);
}

function purge_expired_secret_files()
{
    $stmt = db()->prepare(
        'SELECT stored_name
         FROM secrets
         WHERE expires_at IS NOT NULL
           AND expires_at < NOW()'
    );
    $stmt->execute();

    $deletedFiles = 0;
    foreach ($stmt->fetchAll() as $secret) {
        if (delete_encrypted_secret_file($secret['stored_name'] ?? '')) {
            $deletedFiles++;
        }
    }

    return $deletedFiles;
}

function run_expired_secret_cleanup_once()
{
    static $hasRun = false;
    if ($hasRun) {
        return;
    }

    $hasRun = true;

    try {
        purge_expired_secret_files();
    } catch (Throwable $throwable) {
        error_log('Errore cleanup secret scaduti: ' . $throwable->getMessage());
    }
}

function fetch_sent_secrets_for_user($userId)
{
    $stmt = db()->prepare(
        'SELECT s.*, COUNT(sr.id) AS recipient_count
         FROM secrets s
         LEFT JOIN secret_recipients sr ON sr.secret_id = s.id AND sr.recipient_id != s.owner_id
         WHERE s.owner_id = :user_id
         GROUP BY s.id
         ORDER BY s.created_at DESC'
    );
    $stmt->execute(['user_id' => (int) $userId]);

    return $stmt->fetchAll();
}

function fetch_received_secrets_for_user($userId)
{
    $stmt = db()->prepare(
        'SELECT s.*, u.username AS owner_username, sr.has_opened, sr.opened_at
         FROM secret_recipients sr
         JOIN secrets s ON s.id = sr.secret_id
         JOIN users u ON u.id = s.owner_id
         WHERE sr.recipient_id = :recipient_id AND s.owner_id != :owner_filter_id
         ORDER BY s.created_at DESC'
    );
    $stmt->execute([
        'recipient_id' => (int) $userId,
        'owner_filter_id' => (int) $userId,
    ]);

    return $stmt->fetchAll();
}

function find_secret_with_owner_by_id($secretId)
{
    $stmt = db()->prepare(
        'SELECT s.*, u.username AS owner_username
         FROM secrets s
         JOIN users u ON u.id = s.owner_id
         WHERE s.id = :id'
    );
    $stmt->execute(['id' => (int) $secretId]);

    return $stmt->fetch() ?: null;
}

function find_secret_by_id($secretId)
{
    $stmt = db()->prepare('SELECT * FROM secrets WHERE id = :id');
    $stmt->execute(['id' => (int) $secretId]);

    return $stmt->fetch() ?: null;
}

function find_secret_owner_by_id($secretId)
{
    $stmt = db()->prepare('SELECT id, owner_id FROM secrets WHERE id = :id');
    $stmt->execute(['id' => (int) $secretId]);

    return $stmt->fetch() ?: null;
}

function find_secret_recipient_relation($secretId, $recipientId)
{
    $stmt = db()->prepare(
        'SELECT *
         FROM secret_recipients
         WHERE secret_id = :secret_id AND recipient_id = :recipient_id'
    );
    $stmt->execute([
        'secret_id' => (int) $secretId,
        'recipient_id' => (int) $recipientId,
    ]);

    return $stmt->fetch() ?: null;
}

function find_secret_recipients_details($secretId, $ownerId)
{
    $stmt = db()->prepare(
        'SELECT u.username, u.email, sr.has_opened, sr.opened_at
         FROM secret_recipients sr
         JOIN users u ON u.id = sr.recipient_id
         WHERE sr.secret_id = :secret_id AND sr.recipient_id != :owner_id
         ORDER BY u.username'
    );
    $stmt->execute([
        'secret_id' => (int) $secretId,
        'owner_id' => (int) $ownerId,
    ]);

    return $stmt->fetchAll();
}

function revoke_secret_by_owner($secretId, $ownerId)
{
    $stmt = db()->prepare('UPDATE secrets SET is_revoked = 1 WHERE id = :id AND owner_id = :owner_id');
    $stmt->execute([
        'id' => (int) $secretId,
        'owner_id' => (int) $ownerId,
    ]);

    return $stmt->rowCount() > 0;
}

function create_file_secret_for_user($ownerId, array $file, array $recipientIds, $expiresAt, $maxDownloads)
{
    $plaintext = file_get_contents((string) $file['tmp_name']);
    if ($plaintext === false) {
        throw new Exception('Impossibile leggere il file caricato.');
    }

    $extension = pathinfo((string) $file['name'], PATHINFO_EXTENSION);
    $mimeType = check_mime_type((string) $file['tmp_name']);

    return create_secret_with_recipients([
        'owner_id' => (int) $ownerId,
        'original_name' => basename((string) $file['name']),
        'type' => 'file',
        'mime_type' => $mimeType,
        'plaintext' => $plaintext,
        'extension' => $extension,
        'recipient_ids' => $recipientIds,
        'expires_at' => $expiresAt,
        'max_downloads' => $maxDownloads,
    ]);
}

function create_text_secret_for_user($ownerId, $text, array $recipientIds, $expiresAt, $maxDownloads)
{
    $plaintext = (string) $text;

    return create_secret_with_recipients([
        'owner_id' => (int) $ownerId,
        'original_name' => 'secret-text-' . date('Ymd-His') . '.txt',
        'type' => 'text',
        'mime_type' => 'text/plain',
        'plaintext' => $plaintext,
        'extension' => 'txt',
        'recipient_ids' => $recipientIds,
        'expires_at' => $expiresAt,
        'max_downloads' => $maxDownloads,
    ]);
}

function decrypt_secret_payload_for_recipient(array $secret, array $recipient, $privateKeyPem)
{
    $storedName = basename((string) $secret['stored_name']);
    $storedPath = ENCRYPTED_FILES_PATH . DIRECTORY_SEPARATOR . $storedName;

    if (!is_file($storedPath)) {
        throw new Exception('File cifrato non trovato nello storage.');
    }

    $ciphertext = file_get_contents($storedPath);
    if ($ciphertext === false) {
        throw new Exception('Impossibile leggere il file cifrato.');
    }

    $aesKey = decrypt_aes_key_for_user((string) $recipient['encrypted_aes_key'], (string) $privateKeyPem);
    $plaintext = decrypt_content_aes_gcm($ciphertext, $aesKey, (string) $secret['iv'], (string) $secret['auth_tag']);

    if (!hash_equals((string) $secret['sha256_hash'], hash('sha256', $plaintext))) {
        throw new Exception('Hash SHA-256 non corrispondente.');
    }

    return $plaintext;
}

function mark_secret_download_opened($secretId, $secretRecipientId)
{
    try {
        db()->beginTransaction();

        $updateSecret = db()->prepare('UPDATE secrets SET download_count = download_count + 1 WHERE id = :id');
        $updateSecret->execute(['id' => (int) $secretId]);

        $updateRecipient = db()->prepare(
            'UPDATE secret_recipients
             SET has_opened = 1, opened_at = COALESCE(opened_at, NOW())
             WHERE id = :id'
        );
        $updateRecipient->execute(['id' => (int) $secretRecipientId]);

        db()->commit();
    } catch (Exception $exception) {
        if (db()->inTransaction()) {
            db()->rollBack();
        }
        throw $exception;
    }
}

function create_secret_with_recipients(array $payload)
{
    $storedName = '';

    try {
        $storedName = generate_safe_filename((string) $payload['extension']);
        $storedPath = ENCRYPTED_FILES_PATH . DIRECTORY_SEPARATOR . $storedName;
        $encrypted = encrypt_content_aes_gcm((string) $payload['plaintext']);

        if (file_put_contents($storedPath, $encrypted['ciphertext'], LOCK_EX) === false) {
            throw new Exception('Impossibile salvare il file cifrato.');
        }

        $recipientIds = normalize_secret_recipient_ids((array) $payload['recipient_ids'], (int) $payload['owner_id']);
        $publicKeys = find_public_keys_by_user_ids($recipientIds);

        if (count($publicKeys) !== count($recipientIds)) {
            throw new Exception('Uno o piu destinatari non sono validi.');
        }

        db()->beginTransaction();

        $insertSecret = db()->prepare(
            'INSERT INTO secrets
             (owner_id, original_name, stored_name, type, mime_type, size_bytes, iv, auth_tag, sha256_hash, expires_at, max_downloads)
             VALUES
             (:owner_id, :original_name, :stored_name, :type, :mime_type, :size_bytes, :iv, :auth_tag, :sha256_hash, :expires_at, :max_downloads)'
        );
        $insertSecret->execute([
            'owner_id' => (int) $payload['owner_id'],
            'original_name' => $payload['original_name'],
            'stored_name' => $storedName,
            'type' => $payload['type'],
            'mime_type' => $payload['mime_type'],
            'size_bytes' => strlen((string) $payload['plaintext']),
            'iv' => $encrypted['iv'],
            'auth_tag' => $encrypted['auth_tag'],
            'sha256_hash' => hash('sha256', (string) $payload['plaintext']),
            'expires_at' => $payload['expires_at'],
            'max_downloads' => $payload['max_downloads'],
        ]);
        $secretId = (int) db()->lastInsertId();

        $insertRecipient = db()->prepare(
            'INSERT INTO secret_recipients (secret_id, recipient_id, encrypted_aes_key)
             VALUES (:secret_id, :recipient_id, :encrypted_aes_key)'
        );
        foreach ($recipientIds as $recipientId) {
            $insertRecipient->execute([
                'secret_id' => $secretId,
                'recipient_id' => $recipientId,
                'encrypted_aes_key' => encrypt_aes_key_for_recipient($encrypted['key'], $publicKeys[$recipientId]),
            ]);
        }

        db()->commit();

        return $secretId;
    } catch (Exception $exception) {
        if (db()->inTransaction()) {
            db()->rollBack();
        }

        if ($storedName !== '') {
            @unlink(ENCRYPTED_FILES_PATH . DIRECTORY_SEPARATOR . $storedName);
        }

        throw $exception;
    }
}

function normalize_secret_recipient_ids(array $recipientIds, $ownerId)
{
    $normalizedIds = [];
    foreach ($recipientIds as $recipientId) {
        $recipientId = (int) $recipientId;
        if ($recipientId > 0 && !in_array($recipientId, $normalizedIds, true)) {
            $normalizedIds[] = $recipientId;
        }
    }

    $ownerId = (int) $ownerId;
    if (!in_array($ownerId, $normalizedIds, true)) {
        $normalizedIds[] = $ownerId;
    }

    return $normalizedIds;
}
