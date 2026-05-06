<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/audit.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

$user = current_user();
$secretId = max(0, (int) ($_GET['id'] ?? 0));

$secret = find_secret_with_owner_by_id($secretId);

if (!$secret) {
    flash('error', 'Secret non trovato.');
    redirect('dashboard.php');
}

$recipientRow = find_secret_recipient_relation($secretId, (int) $user['id']);
$isOwner = (int) $secret['owner_id'] === (int) $user['id'];

if (!$recipientRow && !$isOwner) {
    log_action((int) $user['id'], 'unauthorized_view', 'Tentativo su secret #' . $secretId);
    flash('error', 'Non sei autorizzato a visualizzare questo secret.');
    redirect('dashboard.php');
}

$recipients = [];
if ($isOwner) {
    $recipients = find_secret_recipients_details($secretId, (int) $secret['owner_id']);
}

page_header('Dettaglio secret');
?>
<section class="page-title">
    <div>
        <p class="eyebrow">Secret #<?= (int) $secret['id'] ?></p>
        <h1><?= e($secret['original_name']) ?></h1>
    </div>
    <div class="actions">
        <?php if (is_secret_available($secret)): ?>
            <a class="button primary" href="download.php?id=<?= (int) $secret['id'] ?>">
                <?= $secret['type'] === 'text' ? 'Visualizza testo' : 'Scarica file' ?>
            </a>
        <?php endif; ?>
        <?php if ($isOwner && (int) $secret['is_revoked'] === 0): ?>
            <form method="post" action="delete_secret.php" class="inline-form">
                <?= csrf_field() ?>
                <input type="hidden" name="id" value="<?= (int) $secret['id'] ?>">
                <button class="button danger" type="submit" data-confirm="Revocare questo secret?">Revoca</button>
            </form>
        <?php endif; ?>
    </div>
</section>

<section class="grid two">
    <article class="card">
        <h2>Dettagli</h2>
        <dl class="details">
            <dt>Stato</dt><dd><?= e(secret_status($secret)) ?></dd>
            <dt>Tipo</dt><dd><?= e($secret['type']) ?></dd>
            <dt>MIME</dt><dd><?= e($secret['mime_type']) ?></dd>
            <dt>Dimensione</dt><dd><?= e(format_bytes((int) $secret['size_bytes'])) ?></dd>
            <dt>Mittente</dt><dd><?= e($secret['owner_username']) ?></dd>
            <dt>Creato</dt><dd><?= e($secret['created_at']) ?></dd>
            <dt>Scadenza</dt><dd><?= $secret['expires_at'] ? e($secret['expires_at']) : 'Nessuna' ?></dd>
            <dt>Download</dt><dd><?= (int) $secret['download_count'] ?><?= $secret['max_downloads'] ? ' / ' . (int) $secret['max_downloads'] : ' / illimitati' ?></dd>
        </dl>
    </article>
    <article class="card">
        <h2>Integrita</h2>
        <p class="hash"><?= e($secret['sha256_hash']) ?></p>
        <p class="muted">Hash SHA-256 del contenuto originale prima della cifratura.</p>
    </article>
</section>

<?php if ($isOwner): ?>
<section class="panel">
    <h2>Destinatari</h2>
    <?php if (!$recipients): ?>
        <p class="muted">Nessun destinatario esterno.</p>
    <?php else: ?>
        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>Utente</th>
                    <th>Email</th>
                    <th>Aperto</th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($recipients as $recipient): ?>
                    <tr>
                        <td><?= e($recipient['username']) ?></td>
                        <td><?= e($recipient['email']) ?></td>
                        <td><?= (int) $recipient['has_opened'] === 1 ? e($recipient['opened_at']) : 'No' ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</section>
<?php endif; ?>
<?php page_footer(); ?>
