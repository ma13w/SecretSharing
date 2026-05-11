<?php

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/helpers.php';

function generate_safe_filename($extension = 'txt')
{
    $normalizedExtension = strtolower(trim((string) $extension));
    if ($normalizedExtension === '' || !preg_match('/^[a-z0-9]{1,10}$/', $normalizedExtension)) {
        $normalizedExtension = 'txt';
    }

    return bin2hex(random_bytes(24)) . '.enc.' . $normalizedExtension;
}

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
    $stmt = db()->prepare('SELECT stored_name FROM secrets WHERE expires_at IS NOT NULL AND expires_at < NOW()');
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
        purge_expired_session_codes();
        purge_expired_secret_files();
    } catch (Throwable $throwable) {
        error_log('Errore cleanup secret scaduti: ' . $throwable->getMessage());
    }
}

function session_code_ttl_cutoff_datetime()
{
    return date('Y-m-d H:i:s', time() - SESSION_CODE_TTL_SECONDS);
}

function delete_session_code($sessionCode)
{
    $stmt = db()->prepare('DELETE FROM session_codes WHERE session_code = :session_code');
    $stmt->execute(['session_code' => $sessionCode]);

    return $stmt->rowCount() > 0;
}

function purge_expired_session_codes()
{
    $stmt = db()->prepare('DELETE FROM session_codes WHERE last_seen_at < :cutoff');
    $stmt->execute(['cutoff' => session_code_ttl_cutoff_datetime()]);

    return $stmt->rowCount();
}

function is_session_code_active($sessionCode)
{
    $stmt = db()->prepare(
        'SELECT 1
         FROM session_codes
         WHERE session_code = :session_code
           AND last_seen_at >= :cutoff
         LIMIT 1'
    );
    $stmt->execute([
        'session_code' => $sessionCode,
        'cutoff' => session_code_ttl_cutoff_datetime(),
    ]);

    return (bool) $stmt->fetchColumn();
}

function session_code_exists($code)
{
    $stmt = db()->prepare('SELECT 1 FROM session_codes WHERE session_code = :session_code LIMIT 1');
    $stmt->execute(['session_code' => $code]);
    return (bool) $stmt->fetchColumn();
}

function touch_session_code($sessionCode)
{
    $stmt = db()->prepare(
        'INSERT INTO session_codes (session_code, last_seen_at)
         VALUES (:session_code, NOW())
         ON DUPLICATE KEY UPDATE
            last_seen_at = NOW()'
    );
    $stmt->execute([
        'session_code' => $sessionCode,
    ]);
}

function update_session_public_key($sessionCode, $publicKey)
{
    $stmt = db()->prepare(
        'UPDATE session_codes
         SET public_key = :public_key, last_seen_at = NOW()
         WHERE session_code = :session_code
           AND last_seen_at >= :cutoff'
    );
    $stmt->execute([
        'public_key' => $publicKey,
        'session_code' => $sessionCode,
        'cutoff' => session_code_ttl_cutoff_datetime(),
    ]);

    return is_session_code_active($sessionCode);
}

function find_active_session_public_key_by_code($sessionCode)
{
    $stmt = db()->prepare(
        'SELECT public_key
         FROM session_codes
         WHERE session_code = :session_code
           AND last_seen_at >= :cutoff
         LIMIT 1'
    );
    $stmt->execute([
        'session_code' => $sessionCode,
        'cutoff' => session_code_ttl_cutoff_datetime(),
    ]);
    $row = $stmt->fetch();
    if (!$row) {
        return null;
    }

    $publicKey = trim((string) ($row['public_key'] ?? ''));
    return $publicKey === '' ? null : $publicKey;
}

function find_active_public_keys_by_codes(array $recipientCodes)
{
    $keys = [];

    foreach (normalize_secret_recipient_codes($recipientCodes) as $recipientCode) {
        $publicKey = find_active_session_public_key_by_code($recipientCode);
        if ($publicKey !== null) {
            $keys[$recipientCode] = $publicKey;
        }
    }

    return $keys;
}

function fetch_sent_secrets_for_code($sessionCode)
{
    $stmt = db()->prepare(
        'SELECT s.*, COUNT(sr.id) AS recipient_count
         FROM secrets s
         LEFT JOIN secret_recipients sr ON sr.secret_id = s.id
         WHERE s.owner_session_code = :session_code
         GROUP BY s.id
         ORDER BY s.created_at DESC'
    );
    $stmt->execute(['session_code' => $sessionCode]);

    return $stmt->fetchAll();
}

function fetch_received_secrets_for_code($sessionCode)
{
    $stmt = db()->prepare(
        'SELECT s.*, sr.has_opened, sr.opened_at
         FROM secret_recipients sr
         JOIN secrets s ON s.id = sr.secret_id
         WHERE sr.recipient_code = :session_code
         ORDER BY s.created_at DESC'
    );
    $stmt->execute(['session_code' => $sessionCode]);

    return $stmt->fetchAll();
}

function find_secret_with_owner_by_id($secretId)
{
    $stmt = db()->prepare('SELECT s.* FROM secrets s WHERE s.id = :id');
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
    $stmt = db()->prepare('SELECT id, owner_session_code FROM secrets WHERE id = :id');
    $stmt->execute(['id' => (int) $secretId]);

    return $stmt->fetch() ?: null;
}

function find_secret_recipient_relation($secretId, $recipientCode)
{
    $stmt = db()->prepare(
        'SELECT *
         FROM secret_recipients
         WHERE secret_id = :secret_id AND recipient_code = :recipient_code'
    );
    $stmt->execute([
        'secret_id' => (int) $secretId,
        'recipient_code' => $recipientCode,
    ]);

    return $stmt->fetch() ?: null;
}

function find_secret_recipients_details($secretId)
{
    $stmt = db()->prepare(
        'SELECT recipient_code, has_opened, opened_at
         FROM secret_recipients
         WHERE secret_id = :secret_id
         ORDER BY recipient_code'
    );
    $stmt->execute(['secret_id' => (int) $secretId]);

    return $stmt->fetchAll();
}

function revoke_secret_by_owner($secretId, $ownerSessionCode)
{
    $stmt = db()->prepare('UPDATE secrets SET is_revoked = 1 WHERE id = :id AND owner_session_code = :owner_session_code');
    $stmt->execute([
        'id' => (int) $secretId,
        'owner_session_code' => $ownerSessionCode,
    ]);

    return $stmt->rowCount() > 0;
}

function create_client_encrypted_text_secret_for_code($ownerSessionCode, $clientEncryptedPayloadJson, array $recipientCodes, $expiresAt, $maxDownloads)
{
    $payload = json_decode((string) $clientEncryptedPayloadJson, true);
    if (!is_array($payload)) {
        throw new Exception('Payload cifrato non valido.');
    }

    if (($payload['crypto_mode'] ?? '') !== 'client_rsa_aes_gcm') {
        throw new Exception('Modalita crittografica non supportata.');
    }

    foreach (['ciphertext', 'iv'] as $requiredField) {
        if (!is_string($payload[$requiredField] ?? null) || $payload[$requiredField] === '') {
            throw new Exception('Payload cifrato incompleto.');
        }
    }

    if (!is_array($payload['wrapped_keys'] ?? null) || !$payload['wrapped_keys']) {
        throw new Exception('Chiavi cifrate per destinatario mancanti.');
    }

    return create_client_encrypted_secret_with_recipients([
        'owner_session_code' => $ownerSessionCode,
        'original_name' => 'secret-text-' . date('Ymd-His') . '.txt',
        'type' => 'text',
        'mime_type' => 'application/json',
        'size_bytes' => strlen((string) $payload['ciphertext']),
        'crypto_mode' => 'client_rsa_aes_gcm',
        'iv' => (string) $payload['iv'],
        'auth_tag' => '',
        'sha256_hash' => hash('sha256', (string) $clientEncryptedPayloadJson),
        'payload_json' => json_encode([
            'version' => (int) ($payload['version'] ?? 1),
            'crypto_mode' => 'client_rsa_aes_gcm',
            'key_wrap' => 'RSA-OAEP',
            'cipher' => 'AES-GCM',
            'iv' => (string) $payload['iv'],
            'ciphertext' => (string) $payload['ciphertext'],
        ], JSON_UNESCAPED_SLASHES),
        'wrapped_keys' => (array) $payload['wrapped_keys'],
        'recipient_codes' => $recipientCodes,
        'expires_at' => $expiresAt,
        'max_downloads' => $maxDownloads,
    ]);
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

function read_secret_stored_payload(array $secret)
{
    $storedName = basename((string) ($secret['stored_name'] ?? ''));
    if ($storedName === '') {
        throw new Exception('Nome file del secret non valido.');
    }

    $storedPath = ENCRYPTED_FILES_PATH . DIRECTORY_SEPARATOR . $storedName;
    if (!is_file($storedPath)) {
        throw new Exception('File cifrato non trovato nello storage.');
    }

    $payload = file_get_contents($storedPath);
    if ($payload === false) {
        throw new Exception('Impossibile leggere il file cifrato.');
    }

    return $payload;
}

function load_client_encrypted_secret_payload(array $secret)
{
    $payload = json_decode(read_secret_stored_payload($secret), true);
    if (!is_array($payload)) {
        throw new Exception('Payload cifrato non valido.');
    }

    return $payload;
}

function load_client_encrypted_secret_payload_for_recipient(array $secret, array $recipient)
{
    $payload = load_client_encrypted_secret_payload($secret);
    $payload['encrypted_aes_key'] = (string) ($recipient['encrypted_aes_key'] ?? '');
    return $payload;
}

function create_client_encrypted_secret_with_recipients(array $payload)
{
    $storedName = '';

    try {
        $storedName = generate_safe_filename('json');
        $storedPath = ENCRYPTED_FILES_PATH . DIRECTORY_SEPARATOR . $storedName;

        if (file_put_contents($storedPath, (string) $payload['payload_json'], LOCK_EX) === false) {
            throw new Exception('Impossibile salvare il payload cifrato.');
        }

        $recipientCodes = normalize_secret_recipient_codes((array) $payload['recipient_codes']);

        db()->beginTransaction();

        $insertSecret = db()->prepare(
            'INSERT INTO secrets
             (owner_session_code, original_name, stored_name, crypto_mode, type, mime_type, size_bytes, iv, auth_tag, sha256_hash, expires_at, max_downloads)
             VALUES
             (:owner_session_code, :original_name, :stored_name, :crypto_mode, :type, :mime_type, :size_bytes, :iv, :auth_tag, :sha256_hash, :expires_at, :max_downloads)'
        );
        $insertSecret->execute([
            'owner_session_code' => $payload['owner_session_code'],
            'original_name' => $payload['original_name'],
            'stored_name' => $storedName,
            'crypto_mode' => $payload['crypto_mode'],
            'type' => $payload['type'],
            'mime_type' => $payload['mime_type'],
            'size_bytes' => $payload['size_bytes'],
            'iv' => $payload['iv'],
            'auth_tag' => $payload['auth_tag'],
            'sha256_hash' => $payload['sha256_hash'],
            'expires_at' => $payload['expires_at'],
            'max_downloads' => $payload['max_downloads'],
        ]);
        $secretId = (int) db()->lastInsertId();

        $insertRecipient = db()->prepare(
            'INSERT INTO secret_recipients (secret_id, recipient_code, encrypted_aes_key)
             VALUES (:secret_id, :recipient_code, :encrypted_aes_key)'
        );
        foreach ($recipientCodes as $recipientCode) {
            $encryptedAesKey = (string) ($payload['wrapped_keys'][$recipientCode] ?? '');
            if ($encryptedAesKey === '') {
                throw new Exception('Chiave cifrata mancante per il destinatario: ' . $recipientCode);
            }

            if (find_active_session_public_key_by_code($recipientCode) === null) {
                throw new Exception('Codice destinatario non valido o non attivo: ' . $recipientCode);
            }

            $insertRecipient->execute([
                'secret_id' => $secretId,
                'recipient_code' => $recipientCode,
                'encrypted_aes_key' => $encryptedAesKey,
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
function normalize_secret_recipient_codes(array $recipientCodes)
{
    $normalizedCodes = [];
    foreach ($recipientCodes as $recipientCode) {
        $recipientCode = normalize_session_code($recipientCode);
        if (is_valid_session_code($recipientCode) && !in_array($recipientCode, $normalizedCodes, true)) {
            $normalizedCodes[] = $recipientCode;
        }
    }

    return $normalizedCodes;
}
