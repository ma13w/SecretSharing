<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/audit.php';

start_secure_session();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        flash('error', 'Token CSRF non valido.');
        redirect('login.php');
    }

    $identity = trim((string) ($_POST['identity'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    try {
        if (login_user($identity, $password)) {
            log_action((int) $_SESSION['user_id'], 'login', 'Login riuscito');
            redirect('dashboard.php');
        }
    } catch (Exception $exception) {
        // Manteniamo un messaggio generico per non rivelare dettagli sulle chiavi.
    }

    log_action(null, 'login_failed', 'Tentativo di login fallito per: ' . $identity);
    flash('error', 'Credenziali non valide.');
}

page_header('Login');
?>
<section class="panel narrow">
    <h1>Login</h1>
    <form method="post" class="form">
        <?= csrf_field() ?>
        <label>Username o email
            <input type="text" name="identity" required autocomplete="username">
        </label>
        <label>Password
            <input type="password" name="password" required autocomplete="current-password">
        </label>
        <button class="button primary" type="submit">Accedi</button>
    </form>
</section>
<?php page_footer(); ?>

