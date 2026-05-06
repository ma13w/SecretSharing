<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/secret_service.php';

start_secure_session();
require_login();

$user = current_user();

$sentSecrets = fetch_sent_secrets_for_user((int) $user['id']);
$receivedSecrets = fetch_received_secrets_for_user((int) $user['id']);

page_header('Dashboard');
?>
<section class="page-title">
    <div>
        <p class="eyebrow">Bentornato, <?= e($user['username']) ?></p>
        <h1>Dashboard</h1>
    </div>
    <div class="actions">
        <a class="button primary" href="upload.php">Carica file</a>
        <a class="button" href="create_text_secret.php">Crea testo</a>
    </div>
</section>

<section class="panel">
    <h2>Secret inviati</h2>
    <?php if (!$sentSecrets): ?>
        <p class="muted">Non hai ancora inviato secret.</p>
    <?php else: ?>
        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>Nome</th>
                    <th>Tipo</th>
                    <th>Stato</th>
                    <th>Download</th>
                    <th>Destinatari</th>
                    <th>Azione</th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($sentSecrets as $secret): ?>
                    <tr>
                        <td><?= e($secret['original_name']) ?></td>
                        <td><?= e($secret['type']) ?></td>
                        <td><span class="badge"><?= e(secret_status($secret)) ?></span></td>
                        <td><?= (int) $secret['download_count'] ?><?= $secret['max_downloads'] ? ' / ' . (int) $secret['max_downloads'] : '' ?></td>
                        <td><?= (int) $secret['recipient_count'] ?></td>
                        <td><a href="view_secret.php?id=<?= (int) $secret['id'] ?>">Apri</a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</section>

<section class="panel">
    <h2>Secret ricevuti</h2>
    <?php if (!$receivedSecrets): ?>
        <p class="muted">Non hai ancora ricevuto secret.</p>
    <?php else: ?>
        <div class="table-wrap">
            <table>
                <thead>
                <tr>
                    <th>Nome</th>
                    <th>Mittente</th>
                    <th>Tipo</th>
                    <th>Stato</th>
                    <th>Aperto</th>
                    <th>Azione</th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($receivedSecrets as $secret): ?>
                    <tr>
                        <td><?= e($secret['original_name']) ?></td>
                        <td><?= e($secret['owner_username']) ?></td>
                        <td><?= e($secret['type']) ?></td>
                        <td><span class="badge"><?= e(secret_status($secret)) ?></span></td>
                        <td><?= (int) $secret['has_opened'] === 1 ? e($secret['opened_at']) : 'No' ?></td>
                        <td><a href="view_secret.php?id=<?= (int) $secret['id'] ?>">Apri</a></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    <?php endif; ?>
</section>
<?php page_footer(); ?>
