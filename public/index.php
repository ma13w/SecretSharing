<?php

require_once __DIR__ . '/../app/auth.php';
start_secure_session();

if (!empty($_SESSION['session_code'])) {
    redirect('dashboard.php');
}

page_header('Home');
?>
<section class="hero">
    <div>
        <p class="eyebrow">Progetto scolastico di sicurezza informatica</p>
        <h1>Condividi testi e file segreti con un codice sessione temporaneo.</h1>
        <p>
            Ogni sessione riceve un codice numerico casuale. Condividi quel codice per ricevere secret.
        </p>
        <div class="actions">
            <a class="button primary" href="dashboard.php">Apri dashboard</a>
        </div>
    </div>
</section>
<?php page_footer(); ?>
