<?php

require_once __DIR__ . '/config.php';

function validate_upload($file)
{
    $error = $file['error'] ?? UPLOAD_ERR_NO_FILE;
    if ($error !== UPLOAD_ERR_OK) {
        if ($error === UPLOAD_ERR_INI_SIZE || $error === UPLOAD_ERR_FORM_SIZE) {
            return [false, 'Il file supera il limite di 10 MB.'];
        }
        if ($error === UPLOAD_ERR_NO_FILE) {
            return [false, 'Nessun file caricato.'];
        }

        return [false, 'Upload non riuscito. Codice errore: ' . (int) $error];
    }

    if ((int) $file['size'] > MAX_UPLOAD_SIZE) {
        return [false, 'Il file supera il limite di 10 MB.'];
    }

    $originalName = (string) $file['name'];
    $extension = strtolower(pathinfo($originalName, PATHINFO_EXTENSION));

    if ($extension === '' || in_array($extension, FORBIDDEN_EXTENSIONS, true)) {
        return [false, 'Estensione file non consentita.'];
    }

    $mime = check_mime_type((string) $file['tmp_name']);
    if (!in_array($mime, ALLOWED_MIME_TYPES, true)) {
        return [false, 'Tipo MIME non consentito: ' . $mime];
    }

    return [true, ''];
}

function check_mime_type($tmpPath)
{
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    return $finfo->file($tmpPath) ?: 'application/octet-stream';
}

function generate_safe_filename($extension = 'bin')
{
    $extension = strtolower(preg_replace('/[^a-z0-9]/i', '', $extension) ?: 'bin');
    return bin2hex(random_bytes(24)) . '.enc.' . $extension;
}
