<?php

require_once __DIR__ . '/../app/auth.php';
require_once __DIR__ . '/../app/csrf.php';
require_once __DIR__ . '/../app/audit.php';
require_once __DIR__ . '/../app/user_service.php';

start_secure_session();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf_token($_POST['csrf_token'] ?? null)) {
        flash('error', 'Token CSRF non valido.');
        redirect('register.php');
    }

    $username = trim((string) ($_POST['username'] ?? ''));
    $email = trim((string) ($_POST['email'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');

    $validationError = validate_registration_input($username, $email, $password);
    if ($validationError !== null) {
        flash('error', $validationError);
    } else {
        try {
            $newUserId = register_user_account($username, $email, $password);
            log_action($newUserId, 'register', 'Nuovo utente registrato');
            flash('success', 'Registrazione completata. Ora puoi effettuare il login.');
            redirect('login.php');
        } catch (Exception $exception) {
            flash('error', 'Registrazione non riuscita: username o email gia presenti.');
        }
    }
}

page_header('Registrazione');
?>
<section class="panel narrow">
    <h1>Registrazione</h1>
    <form method="post" class="form">
        <?= csrf_field() ?>
        <label>Username
            <input type="text" name="username" required minlength="3" maxlength="50" autocomplete="username">
        </label>
        <label>Email
            <input type="email" name="email" required autocomplete="email">
        </label>
        <label>Password
            <input type="password" name="password" required minlength="8" autocomplete="new-password">
        </label>
        <button class="button primary" type="submit">Registrati</button>
    </form>
</section>
<?php page_footer(); ?>
