<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/upload_security.php';
require_once __DIR__ . '/../app/audit.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

$user = current_user();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        flash('error', 'Token CSRF non valido.');
        redirect('create_text_secret.php');
    }

    $text = trim((string) ($_POST['secret_text'] ?? ''));
    $recipientIds = selected_recipients_from_post();
    $expiresAt = trim((string) ($_POST['expires_at'] ?? ''));
    $expiresAt = $expiresAt === '' ? null : str_replace('T', ' ', $expiresAt) . ':00';
    $maxDownloads = trim((string) ($_POST['max_downloads'] ?? ''));
    $maxDownloads = $maxDownloads === '' ? null : max(1, (int) $maxDownloads);

    if ($text === '') {
        flash('error', 'Il testo segreto non puo essere vuoto.');
    } elseif (strlen($text) > MAX_UPLOAD_SIZE) {
        flash('error', 'Il testo supera il limite di 10 MB.');
    } elseif (!$recipientIds) {
        flash('error', 'Seleziona almeno un destinatario.');
    } else {
        try {
            $secretId = create_text_secret_for_user(
                (int) $user['id'],
                $text,
                $recipientIds,
                $expiresAt,
                $maxDownloads
            );
            log_action((int) $user['id'], 'create_text', 'Secret testo #' . $secretId . ' creato');
            flash('success', 'Testo cifrato e condiviso correttamente.');
            redirect('view_secret.php?id=' . $secretId);
        } catch (Exception $exception) {
            flash('error', 'Creazione non riuscita: ' . $exception->getMessage());
        }
    }
}

page_header('Crea testo segreto');
?>
<section class="panel">
    <h1>Crea un testo segreto</h1>
    <form method="post" class="form">
        <?= csrf_field() ?>
        <label>Testo
            <textarea name="secret_text" required rows="10" maxlength="<?= MAX_UPLOAD_SIZE ?>"></textarea>
        </label>
        <fieldset>
            <legend>Destinatari</legend>
            <div class="recipient-picker" data-search-url="search_users.php">
                <label>Cerca utenti
                    <input type="search" class="recipient-search" placeholder="Scrivi almeno 2 caratteri" autocomplete="off">
                </label>
                <div class="recipient-results" aria-live="polite"></div>
                <div class="selected-recipients"></div>
                <p class="hint">Puoi selezionare piu destinatari. Il form inviera solo gli utenti scelti.</p>
            </div>
        </fieldset>
        <div class="two-cols">
            <label>Scadenza
                <input type="datetime-local" name="expires_at">
            </label>
            <label>Max download
                <input type="number" name="max_downloads" min="1" placeholder="Illimitati">
            </label>
        </div>
        <button class="button primary" type="submit">Cifra e condividi</button>
    </form>
</section>
<?php page_footer(); ?>
