<?php

function e($value)
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function redirect($path)
{
    header('Location: ' . $path);
    exit;
}

function flash($key, $message = null)
{
    if ($message !== null) {
        $_SESSION['flash'][$key] = $message;
        return null;
    }

    if (!isset($_SESSION['flash'][$key])) {
        return null;
    }

    $stored = $_SESSION['flash'][$key];
    unset($_SESSION['flash'][$key]);
    return $stored;
}

function format_bytes($bytes)
{
    if ($bytes >= 1048576) {
        return round($bytes / 1048576, 2) . ' MB';
    }

    if ($bytes >= 1024) {
        return round($bytes / 1024, 2) . ' KB';
    }

    return $bytes . ' B';
}

function secret_status($secret)
{
    if ((int) $secret['is_revoked'] === 1) {
        return 'Revocato';
    }

    if (!empty($secret['expires_at']) && strtotime((string) $secret['expires_at']) < time()) {
        return 'Scaduto';
    }

    if ($secret['max_downloads'] !== null && (int) $secret['download_count'] >= (int) $secret['max_downloads']) {
        return 'Limite download raggiunto';
    }

    return 'Attivo';
}

function is_secret_available($secret)
{
    return secret_status($secret) === 'Attivo';
}

function selected_recipient_codes_from_post()
{
    $raw = trim((string) ($_POST['recipient_codes'] ?? ''));
    if ($raw === '') {
        return [];
    }

    $parts = preg_split('/[\s,;]+/', $raw);
    $codes = [];

    foreach ((array) $parts as $part) {
        $code = normalize_session_code($part);
        if (is_valid_session_code($code) && !in_array($code, $codes, true)) {
            $codes[] = $code;
        }
    }

    return $codes;
}

function normalize_session_code($rawValue)
{
    $normalized = strtoupper((string) $rawValue);
    return preg_replace('/[^A-Z2-7]/', '', $normalized) ?? '';
}

function is_valid_session_code($code)
{
    return is_string($code)
        && strlen($code) === SESSION_CODE_LENGTH
        && preg_match('/^[A-Z2-7]{' . SESSION_CODE_LENGTH . '}$/', $code) === 1;
}

function format_session_code($code)
{
    $code = normalize_session_code($code);
    return trim(chunk_split($code, 4, '-'), '-');
}

function page_header($title)
{
    $user = current_user();
    $sessionCode = (string) ($user['session_code'] ?? '');
    $csrfToken = function_exists('csrf_token') ? csrf_token() : '';
    $stylePath = BASE_PATH . '/public/assets/style.css';
    $scriptPath = BASE_PATH . '/public/assets/app.js';
    $styleVersion = is_file($stylePath) ? (string) filemtime($stylePath) : '1';
    $scriptVersion = is_file($scriptPath) ? (string) filemtime($scriptPath) : '1';
    ?>
<!doctype html>
<html lang="it">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($title) ?> - Secure Secret Sharing</title>
    <?php if ($csrfToken !== ''): ?>
        <meta name="csrf-token" content="<?= e($csrfToken) ?>">
    <?php endif; ?>
    <link rel="stylesheet" href="assets/style.css?v=<?= e($styleVersion) ?>">
    <script src="assets/app.js?v=<?= e($scriptVersion) ?>" defer></script>
</head>
<body data-session-code="<?= e($sessionCode) ?>">
<header class="topbar">
    <a class="brand" href="index.php">Secure Secret Sharing</a>
    <nav>
        <a href="dashboard.php">Dashboard</a>
        <a href="create_text_secret.php">Nuovo testo</a>
        <a href="logout.php">Nuovo codice</a>
    </nav>
</header>
<main class="container">
<?php foreach (['error', 'success', 'info'] as $type): ?>
    <?php if ($message = flash($type)): ?>
        <div class="alert <?= e($type) ?>"><?= e($message) ?></div>
    <?php endif; ?>
<?php endforeach; ?>
<section class="panel">
    <p><strong>Il tuo codice sessione:</strong> <code><?= e(format_session_code($user['session_code'] ?? '')) ?></code></p>
    <p class="muted">Condividi questo codice temporaneo per ricevere secret.</p>
</section>
    <?php
}

function page_footer()
{
    ?>
</main>
<footer class="footer">
    Progetto didattico PHP 8+ con AES-256-GCM, PDO e CSRF.
</footer>
</body>
</html>
    <?php
}
