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

function ensure_sodium_available()
{
    if (!function_exists('sodium_crypto_box_seed_keypair')) {
        throw new Exception('Estensione Sodium non disponibile: impossibile usare PKI didattica.');
    }
}

function argon2id_salt_from_app_secret()
{
    $raw = hash('sha256', (string) APP_SECRET_KEY, true);
    return substr($raw, 0, SODIUM_CRYPTO_PWHASH_SALTBYTES);
}

function derive_keypair_from_crypto_secret($cryptoSecret)
{
    ensure_sodium_available();

    $seed = sodium_crypto_pwhash(
        SODIUM_CRYPTO_BOX_SEEDBYTES,
        (string) $cryptoSecret,
        argon2id_salt_from_app_secret(),
        SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
        SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
        SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
    );
    $keypair = sodium_crypto_box_seed_keypair($seed);

    return [
        'public_key' => sodium_crypto_box_publickey($keypair),
        'private_key' => sodium_crypto_box_secretkey($keypair),
        'keypair' => $keypair,
    ];
}

function encrypt_aes_key_for_crypto_secret($aesKey, $recipientCryptoSecret)
{
    $recipientKeys = derive_keypair_from_crypto_secret($recipientCryptoSecret);
    $sealed = sodium_crypto_box_seal($aesKey, $recipientKeys['public_key']);
    return base64_encode($sealed);
}

function decrypt_aes_key_for_crypto_secret($encryptedAesKey, $recipientCryptoSecret)
{
    $payload = base64_decode((string) $encryptedAesKey, true);
    if ($payload === false) {
        throw new Exception('Chiave AES cifrata non valida.');
    }

    $recipientKeys = derive_keypair_from_crypto_secret($recipientCryptoSecret);
    $aesKey = sodium_crypto_box_seal_open($payload, $recipientKeys['keypair']);

    if ($aesKey === false) {
        throw new Exception('Impossibile decifrare la chiave AES per questa sessione.');
    }

    return $aesKey;
}
