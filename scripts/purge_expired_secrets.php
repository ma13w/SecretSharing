<?php

require_once __DIR__ . '/../app/secret_service.php';

try {
    $deletedFiles = purge_expired_secret_files();
    echo 'Cleanup completato. File cifrati rimossi: ' . $deletedFiles . PHP_EOL;
    exit(0);
} catch (Throwable $throwable) {
    fwrite(STDERR, 'Errore cleanup: ' . $throwable->getMessage() . PHP_EOL);
    exit(1);
}
