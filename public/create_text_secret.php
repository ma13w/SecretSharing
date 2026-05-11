<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

$user = current_user();
$prefillRecipientCode = normalize_session_code($_GET['to'] ?? '');
$prefillRecipientCode = is_valid_session_code($prefillRecipientCode) ? $prefillRecipientCode : '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        flash('error', 'Token CSRF non valido.');
        redirect('create_text_secret.php');
    }

    $recipientCodes = selected_recipient_codes_from_post();
    $expiresAt = trim((string) ($_POST['expires_at'] ?? ''));
    $expiresAt = $expiresAt === '' ? null : str_replace('T', ' ', $expiresAt) . ':00';
    $maxDownloads = trim((string) ($_POST['max_downloads'] ?? ''));
    $maxDownloads = $maxDownloads === '' ? null : max(1, (int) $maxDownloads);
    $clientEncryptedPayload = trim((string) ($_POST['client_encrypted_payload'] ?? ''));

    if (!$recipientCodes) {
        flash('error', 'Inserisci almeno un codice sessione destinatario.');
    } elseif ($clientEncryptedPayload === '') {
        flash('error', 'Il payload cifrato non e presente.');
    } else {
        try {
            $secretId = create_client_encrypted_text_secret_for_code((string) $user['session_code'], $clientEncryptedPayload, $recipientCodes, $expiresAt, $maxDownloads);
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
    <form method="post" class="form" data-e2e-create-form>
        <?= csrf_field() ?>
        <label>Testo
            <textarea name="secret_text" required rows="10" maxlength="<?= MAX_UPLOAD_SIZE ?>"></textarea>
        </label>
        <label>Codici sessione destinatari
            <input type="text" name="recipient_codes" required placeholder="Es: AB7K9Q2MXT4R6L8N" value="<?= e($prefillRecipientCode) ?>">
            <span class="hint">Inserisci uno o più codici separati da virgola o spazio.</span>
        </label>
        <div class="two-cols">
            <label>Scadenza
                <input type="datetime-local" name="expires_at">
            </label>
            <label>Max download
                <input type="number" name="max_downloads" min="1" placeholder="Illimitati">
            </label>
        </div>
        <input type="hidden" name="client_encrypted_payload" value="">
        <button class="button primary" type="submit">Cifra e condividi</button>
        <p class="muted" data-e2e-status></p>
    </form>
</section>
<?php page_footer(); ?>
