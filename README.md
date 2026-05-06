# Secure Secret Sharing (School Edition)

Versione semplificata, solo **testi segreti** con codice sessione temporaneo.

## Flusso

- Ogni sessione genera un codice casuale base32 a 16 caratteri.
- Per ricevere secret, condividi il tuo codice.
- Il mittente crea un testo segreto e inserisce uno o più codici destinatari.
- Il testo è cifrato con AES-256-GCM e resta cifrato nello storage.
- La chiave AES è cifrata per destinatario usando un segreto crittografico interno non visibile.

## Sicurezza mantenuta

- Cifratura AES-256-GCM lato server.
- Prepared statements PDO (anti SQL injection).
- CSRF token nei form POST.
- Controlli di autorizzazione su visualizzazione, download e revoca.

## Installazione

1. Importa `sql/schema.sql`.
2. Configura DB in `app/config.php` o variabili ambiente.
3. Imposta variabili ambiente obbligatorie:
   - `APP_SECRET_KEY`
   - `SESSION_SECRET_KEK`
4. Assicurati che `storage/encrypted_files/` sia scrivibile.
5. Avvia:

```bash
php -S localhost:8000 -t public
```

Apri `http://localhost:8000`.

## Docker

```bash
docker compose up --build
```

## Migrazione DB (se hai un database gia esistente)

```sql
TRUNCATE TABLE session_codes;

ALTER TABLE session_codes
  ADD COLUMN crypto_secret_enc TEXT NOT NULL AFTER session_code,
  ADD COLUMN crypto_secret_iv VARCHAR(64) NOT NULL AFTER crypto_secret_enc,
  ADD COLUMN crypto_secret_tag VARCHAR(64) NOT NULL AFTER crypto_secret_iv,
  ADD COLUMN kek_version TINYINT UNSIGNED NOT NULL DEFAULT 1 AFTER crypto_secret_tag;

ALTER TABLE session_codes
  DROP COLUMN crypto_secret;
```
