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

function selected_recipients_from_post()
{
    $recipients = $_POST['recipients'] ?? [];
    if (!is_array($recipients)) {
        return [];
    }

    $ids = [];
    foreach ($recipients as $recipientId) {
        $recipientId = (int) $recipientId;
        if ($recipientId > 0 && !in_array($recipientId, $ids, true)) {
            $ids[] = $recipientId;
        }
    }

    return $ids;
}

function page_header($title)
{
    $user = current_user();
    ?>
<!doctype html>
<html lang="it">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title><?= e($title) ?> - Secure Secret Sharing</title>
    <link rel="stylesheet" href="assets/style.css">
    <script src="assets/app.js" defer></script>
</head>
<body>
<header class="topbar">
    <a class="brand" href="index.php">Secure Secret Sharing</a>
    <nav>
        <?php if ($user): ?>
            <a href="dashboard.php">Dashboard</a>
            <a href="upload.php">Upload</a>
            <a href="create_text_secret.php">Testo</a>
            <a href="logout.php">Logout</a>
        <?php else: ?>
            <a href="login.php">Login</a>
            <a href="register.php">Registrati</a>
        <?php endif; ?>
    </nav>
</header>
<main class="container">
<?php foreach (['error', 'success', 'info'] as $type): ?>
    <?php if ($message = flash($type)): ?>
        <div class="alert <?= e($type) ?>"><?= e($message) ?></div>
    <?php endif; ?>
<?php endforeach; ?>
    <?php
}

function page_footer()
{
    ?>
</main>
<footer class="footer">
    Progetto didattico PHP 8+ con AES-256-GCM, RSA-OAEP, PDO e CSRF.
</footer>
</body>
</html>
    <?php
}
