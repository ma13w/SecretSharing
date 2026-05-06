<?php

require_once __DIR__ . '/../app/auth.php';
start_secure_session();

page_header('Home');
?>
<section class="hero">
    <div>
        <p class="eyebrow">Progetto scolastico di sicurezza informatica</p>
        <h1>Condividi testi e file segreti con crittografia ibrida.</h1>
        <p>
            Il contenuto viene cifrato con AES-256-GCM. La chiave AES viene protetta con RSA-OAEP
            per ogni destinatario autorizzato.
        </p>
        <div class="actions">
            <a class="button primary" href="register.php">Crea account</a>
            <a class="button" href="login.php">Accedi</a>
        </div>
    </div>
</section>

<section class="grid three">
    <article class="card">
        <h2>AES-256-GCM</h2>
        <p>Cifra il file o il testo e produce anche un authentication tag per verificare l'integrita.</p>
    </article>
    <article class="card">
        <h2>RSA-OAEP</h2>
        <p>Protegge solo la chiave AES, evitando l'errore di cifrare direttamente file grandi con RSA.</p>
    </article>
    <article class="card">
        <h2>Audit log</h2>
        <p>Registra registrazioni, login, upload, download, revoche e tentativi non autorizzati.</p>
    </article>
</section>
<?php page_footer(); ?>

