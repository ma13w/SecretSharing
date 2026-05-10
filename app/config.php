<?php

// Configurazione base: Docker usa variabili d'ambiente, XAMPP/Laragon usano i default.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_secret_sharing');
define('DB_USER', getenv('DB_USER') ?: 'root');
define('DB_PASS', getenv('DB_PASS') ?: '');
define('DB_CHARSET', getenv('DB_CHARSET') ?: 'utf8mb4');

function require_env_value($name)
{
    $value = getenv($name);
    if (!is_string($value) || trim($value) === '') {
        throw new Exception('Variabile ambiente obbligatoria mancante: ' . $name);
    }

    return $value;
}

const APP_NAME = 'Secure Secret Sharing';
const MAX_UPLOAD_SIZE = 10 * 1024 * 1024; // 10 MB
const SESSION_CODE_LENGTH = 16;
const SESSION_CODE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const SESSION_CODE_TTL_SECONDS = 1800;
define('APP_ENV', getenv('APP_ENV') ?: 'production');
define('ALLOW_INSECURE_HTTP', filter_var(getenv('ALLOW_INSECURE_HTTP') ?: false, FILTER_VALIDATE_BOOLEAN));
define('TRUST_PROXY_HEADERS', filter_var(getenv('TRUST_PROXY_HEADERS') ?: false, FILTER_VALIDATE_BOOLEAN));
define('APP_SECRET_KEY', require_env_value('APP_SECRET_KEY'));
define('SESSION_SECRET_KEK', require_env_value('SESSION_SECRET_KEK'));

define('BASE_PATH', dirname(__DIR__));
define('STORAGE_PATH', BASE_PATH . DIRECTORY_SEPARATOR . 'storage');
define('ENCRYPTED_FILES_PATH', STORAGE_PATH . DIRECTORY_SEPARATOR . 'encrypted_files');

const FORBIDDEN_EXTENSIONS = [
    'php', 'php3', 'php4', 'php5', 'phtml', 'exe', 'sh', 'bat', 'cmd', 'com', 'js'
];

const ALLOWED_MIME_TYPES = [
    'text/plain',
    'text/csv',
    'application/pdf',
    'image/png',
    'image/jpeg',
    'image/gif',
    'application/zip',
    'application/x-zip-compressed',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
];
