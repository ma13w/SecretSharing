<?php

function generate_aes_key()
{
    return random_bytes(32);
}

function encrypt_content_aes_gcm($plaintext, $aad = '')
{
    $key = generate_aes_key();
    $iv = random_bytes(12);
    $tag = '';

    $ciphertext = openssl_encrypt(
        $plaintext,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag,
        $aad,
        16
    );

    if ($ciphertext === false) {
        throw new Exception('Errore durante la cifratura AES-GCM.');
    }

    return [
        'key' => $key,
        'ciphertext' => $ciphertext,
        'iv' => base64_encode($iv),
        'auth_tag' => base64_encode($tag),
    ];
}

function decrypt_content_aes_gcm($ciphertext, $key, $iv, $authTag, $aad = '')
{
    $decodedIv = base64_decode($iv, true);
    $decodedTag = base64_decode($authTag, true);

    if ($decodedIv === false || $decodedTag === false) {
        throw new Exception('IV o authentication tag non validi.');
    }

    $plaintext = openssl_decrypt(
        $ciphertext,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $decodedIv,
        $decodedTag,
        $aad
    );

    if ($plaintext === false) {
        throw new Exception('Decifratura fallita: contenuto alterato o chiave errata.');
    }

    return $plaintext;
}

function generate_key_pair()
{
    $resource = openssl_pkey_new([
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
        'private_key_bits' => 2048,
    ]);

    if ($resource === false) {
        throw new Exception('Impossibile generare la coppia di chiavi RSA.');
    }

    $privateKey = '';
    if (!openssl_pkey_export($resource, $privateKey)) {
        throw new Exception('Impossibile esportare la chiave privata RSA.');
    }

    $details = openssl_pkey_get_details($resource);
    if ($details === false || empty($details['key'])) {
        throw new Exception('Impossibile esportare la chiave pubblica RSA.');
    }

    return [
        'public_key' => $details['key'],
        'private_key' => $privateKey,
    ];
}

function derive_private_key_encryption_key($password, $salt)
{
    return hash_pbkdf2('sha256', $password, $salt, 200000, 32, true);
}

function encrypt_private_key_with_password($privateKeyPem, $password)
{
    $salt = random_bytes(16);
    $iv = random_bytes(12);
    $tag = '';
    $key = derive_private_key_encryption_key($password, $salt);

    $ciphertext = openssl_encrypt(
        $privateKeyPem,
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $iv,
        $tag
    );

    if ($ciphertext === false) {
        throw new Exception('Impossibile cifrare la chiave privata.');
    }

    $json = json_encode([
        'kdf' => 'pbkdf2-sha256',
        'iterations' => 200000,
        'salt' => base64_encode($salt),
        'iv' => base64_encode($iv),
        'tag' => base64_encode($tag),
        'ciphertext' => base64_encode($ciphertext),
    ]);

    if ($json === false) {
        throw new Exception('Impossibile preparare la chiave privata cifrata.');
    }

    return $json;
}

function decrypt_private_key_with_password($encryptedPrivateKey, $password)
{
    $data = json_decode($encryptedPrivateKey, true);
    if (!is_array($data)) {
        throw new Exception('Formato della chiave privata cifrata non valido.');
    }
    $salt = base64_decode((string) $data['salt'], true);
    $iv = base64_decode((string) $data['iv'], true);
    $tag = base64_decode((string) $data['tag'], true);
    $ciphertext = base64_decode((string) $data['ciphertext'], true);

    if ($salt === false || $iv === false || $tag === false || $ciphertext === false) {
        throw new Exception('Formato della chiave privata cifrata non valido.');
    }

    $key = derive_private_key_encryption_key($password, $salt);
    $privateKey = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);

    if ($privateKey === false) {
        throw new Exception('Password errata o chiave privata danneggiata.');
    }

    return $privateKey;
}

function encrypt_aes_key_for_recipient($aesKey, $publicKeyPem)
{
    $encrypted = '';
    $ok = openssl_public_encrypt($aesKey, $encrypted, $publicKeyPem, OPENSSL_PKCS1_OAEP_PADDING);

    if (!$ok) {
        throw new Exception('Impossibile cifrare la chiave AES per un destinatario.');
    }

    return base64_encode($encrypted);
}

function decrypt_aes_key_for_user($encryptedAesKey, $privateKeyPem)
{
    $ciphertext = base64_decode($encryptedAesKey, true);
    if ($ciphertext === false) {
        throw new Exception('Chiave AES cifrata non valida.');
    }

    $aesKey = '';
    $ok = openssl_private_decrypt($ciphertext, $aesKey, $privateKeyPem, OPENSSL_PKCS1_OAEP_PADDING);

    if (!$ok) {
        throw new Exception('Impossibile decifrare la chiave AES.');
    }

    return $aesKey;
}
