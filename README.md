# Secure Secret Sharing

Progetto scolastico in plain PHP 8+ per condividere file o testi segreti tra utenti registrati.
Il contenuto viene cifrato con AES-256-GCM e la chiave AES viene cifrata con RSA-OAEP per ogni destinatario.

## Obiettivo

L'applicazione permette a un mittente di:

- registrarsi e ricevere una coppia di chiavi RSA;
- caricare un file oppure scrivere un testo;
- scegliere uno o piu destinatari registrati;
- cifrare il contenuto lato server con AES-256-GCM;
- salvare una copia della chiave AES cifrata con la public key di ogni destinatario;
- revocare un secret gia inviato.

Il destinatario puo accedere solo ai secret a lui assegnati e scaricare o visualizzare il contenuto decifrato.

## Architettura

```text
browser
  -> public/*.php
  -> app/auth.php, csrf.php, crypto.php, upload_security.php
  -> MySQL/MariaDB
  -> storage/encrypted_files/
```

La cartella `public/` e l'unica da esporre come document root. I file cifrati restano in `storage/encrypted_files/`, fuori dalla web root.

## Crittografia ibrida

Il progetto non cifra mai file grandi direttamente con RSA.

Flusso:

1. Per ogni secret viene generata una chiave AES casuale da 32 byte.
2. Il file o testo viene cifrato con AES-256-GCM.
3. Vengono salvati ciphertext, IV/nonce casuale e authentication tag.
4. La chiave AES viene cifrata con RSA-OAEP usando la public key di ogni destinatario.
5. Per ogni destinatario viene salvata una riga in `secret_recipients`.

Alla registrazione il server genera una coppia RSA. La public key viene salvata in chiaro; la private key viene cifrata con AES-256-GCM usando una chiave derivata dalla password dell'utente tramite PBKDF2-SHA256. Questa e una scelta semplificata per rendere il progetto realizzabile a scuola.

## Threat model

Il progetto protegge contro:

- download non autorizzati tramite controlli server-side;
- accesso diretto ai file caricati, perche vengono salvati cifrati fuori da `public/`;
- SQL injection tramite PDO e prepared statements;
- furto di password in chiaro, perche viene salvato solo `password_hash()` con `PASSWORD_ARGON2ID`;
- modifica accidentale o malevola del ciphertext, rilevata da AES-GCM e dal controllo SHA-256.

Non protegge completamente contro:

- server compromesso durante una sessione utente attiva;
- amministratore del database malevolo con accesso anche al codice server;
- assenza di HTTPS in ambiente reale;
- malware sul browser o sul computer dell'utente.

## Database

Lo schema si trova in `sql/schema.sql` e crea:

- `users`: utenti, password hash, public key, private key cifrata;
- `secrets`: metadati del secret, IV, authentication tag, hash, limiti e stato;
- `secret_recipients`: chiave AES cifrata per ogni destinatario;
- `audit_logs`: eventi di sicurezza e operazioni importanti.

## Installazione

1. Crea un database MySQL/MariaDB importando `sql/schema.sql`.
2. Modifica `app/config.php` con host, nome database, utente e password.
3. Assicurati che PHP abbia abilitate le estensioni `pdo_mysql` e `openssl`.
4. Verifica che `storage/encrypted_files/` sia scrivibile dal server web.
5. Avvia il server puntando a `public/`.

Con PHP built-in server:

```bash
php -S localhost:8000 -t public
```

Poi apri:

```text
http://localhost:8000
```

Con XAMPP o Laragon, imposta la document root del virtual host sulla cartella `public/`.

## Pulizia file scaduti

I file cifrati dei secret scaduti vengono eliminati automaticamente dal server durante le richieste web.

Per una rimozione piu puntuale (anche senza traffico), puoi schedulare:

```bash
php scripts/purge_expired_secrets.php
```

## Avvio con Docker

Il progetto include `docker-compose.yml` con:

- PHP 8.2 + Apache sulla porta `8080`;
- MariaDB sulla porta host `3307`;
- Adminer sulla porta `8081`;
- import automatico di `sql/schema.sql` al primo avvio del volume database.

Avvio:

```bash
docker compose up --build
```

Apri l'app:

```text
http://localhost:8080
```

Apri Adminer:

```text
http://localhost:8081
```

Credenziali database per Adminer:

```text
Sistema: MySQL
Server: db
Utente: secret_user
Password: secret_pass
Database: secure_secret_sharing
```

Per ricreare il database da zero:

```bash
docker compose down -v
docker compose up --build
```

## Screenshot placeholders

- Home page: schermata introduttiva del progetto.
- Registrazione: form username, email e password.
- Dashboard: tabella secret inviati e ricevuti.
- Upload: form file, destinatari, scadenza e limite download.
- Dettaglio secret: stato, hash, destinatari e pulsante download.

## Sicurezza web implementata

- PDO con prepared statements.
- CSRF token in tutti i form POST.
- `htmlspecialchars()` per output HTML.
- Session cookie `HttpOnly`, `SameSite=Lax`, `Secure` se HTTPS.
- `session_regenerate_id(true)` dopo login.
- Validazione server-side di input, file, estensioni e MIME type.
- Blocco estensioni pericolose come `.php`, `.phtml`, `.exe`, `.sh`, `.bat`, `.js`.
- Audit log per registrazione, login, upload, creazione testo, download, revoca e tentativi non autorizzati.

## Limiti del progetto

- Progetto didattico: non usare in produzione senza revisione security.
- Gestione chiavi semplificata: la private key viene decifrata lato server durante la sessione.
- In un sistema reale sarebbe meglio usare WebCrypto API e mantenere la private key interamente lato client.
- HTTPS e obbligatorio in ambiente reale.
- Backup, rotazione chiavi, rate limiting avanzato e recovery account non sono implementati.
- RSA-OAEP tramite OpenSSL PHP usa le primitive disponibili dell'estensione; per requisiti enterprise servirebbe una specifica crittografica piu rigida.

## Miglioramenti futuri

- Generazione chiavi RSA-OAEP nel browser con WebCrypto.
- Private key mai inviata al server.
- Rate limiting per login e download.
- Pannello admin per consultare audit log e statistiche.
- Cancellazione sicura o retention policy dei secret revocati/scaduti.
- Test automatici con database dedicato.
