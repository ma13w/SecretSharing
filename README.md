# Secure Secret Sharing

Applicazione PHP didattica per condividere testi segreti con **cifratura end-to-end reale lato client**.

Il progetto non usa account, email o password applicative. Ogni visitatore riceve una sessione temporanea con un `session_code`. Quel codice viene condiviso con il mittente, che puo' inviare un secret solo a destinatari che hanno una sessione attiva e una chiave pubblica registrata.

## Obiettivo

Il contenuto del secret:

- viene cifrato nel browser del mittente
- viene decifrato nel browser del destinatario
- non viene mai conosciuto dal server

Il server gestisce solo:

- sessioni
- codici destinatari
- metadati del secret
- revoca
- scadenza
- limiti di apertura

## Modello crittografico

Il flusso usa:

- `RSA-OAEP` per cifrare la chiave AES per ogni destinatario
- `AES-GCM` per cifrare il testo del secret
- `Web Crypto API` nel browser

Ogni sessione/browser:

1. genera una coppia di chiavi RSA nel browser
2. salva la chiave privata in `localStorage`
3. invia al server solo la chiave pubblica

Quando un mittente crea un secret:

1. il browser genera una chiave AES casuale
2. cifra il testo con AES-GCM
3. cifra la chiave AES con la chiave pubblica di ogni destinatario
4. invia al server solo ciphertext, IV e chiavi AES cifrate

Quando un destinatario apre un secret:

1. il server restituisce solo il payload cifrato e la sua `encrypted_aes_key`
2. il browser usa la chiave privata locale per recuperare la chiave AES
3. il browser decifra il testo localmente

## Limite importante

La chiave privata resta nel browser locale. Quindi:

- se cambi browser o dispositivo, non puoi aprire i secret vecchi
- se cancelli i dati del browser, perdi la chiave privata
- se fai logout e ottieni un nuovo `session_code`, nasce una nuova identita'

Per questo progetto didattico va bene: il modello e' volutamente semplice e legato alla sessione corrente.

## Funzionamento applicativo

### 1. Prima visita

Quando l'utente apre il sito:

- viene aperta una sessione PHP sicura
- viene generato un `session_code`
- il codice viene salvato in `session_codes`
- il browser genera e registra la chiave pubblica tramite `session_key.php`

### 2. Condivisione del codice

Il destinatario comunica il proprio `session_code` al mittente.

Il pulsante "Condividi" in dashboard copia un link del tipo:

```text
/create_text_secret.php?to=CODICE
```

Quel link non autentica nulla: serve solo a precompilare il form.

### 3. Creazione del secret

In [public/create_text_secret.php](/mnt/datas/capolavoro-info-2026/public/create_text_secret.php:14):

- il mittente inserisce testo, destinatari, scadenza opzionale e max download
- il JavaScript recupera le chiavi pubbliche dei destinatari da `recipient_keys.php`
- il browser cifra il testo
- il server salva il payload JSON cifrato su disco
- il server salva in `secret_recipients` la `encrypted_aes_key` per ogni destinatario

### 4. Apertura del secret

In [public/view_secret.php](/mnt/datas/capolavoro-info-2026/public/view_secret.php:19) e [public/download.php](/mnt/datas/capolavoro-info-2026/public/download.php:1):

- il server controlla che la sessione corrente sia destinataria
- restituisce il payload cifrato
- il browser decifra il contenuto localmente
- il server aggiorna `download_count`, `has_opened` e `opened_at`

### 5. Revoca e scadenza

Restano gestite lato server:

- revoca del secret
- scadenza temporale
- limite massimo di aperture

## Struttura del progetto

- `public/`: pagine HTTP ed endpoint
- `app/`: logica applicativa e accesso DB
- `sql/schema.sql`: schema MariaDB
- `storage/encrypted_files/`: payload cifrati salvati su disco
- `docker/`: configurazione PHP/Apache
- `docker-compose.yml`: stack locale
- `scripts/debug_pki_flow.py`: script di debug del flusso PKI

## File principali

- [public/assets/app.js](/mnt/datas/capolavoro-info-2026/public/assets/app.js:1): generazione chiavi, cifratura, decifratura, chiamate agli endpoint PKI
- [public/session_key.php](/mnt/datas/capolavoro-info-2026/public/session_key.php:1): registra la chiave pubblica della sessione
- [public/recipient_keys.php](/mnt/datas/capolavoro-info-2026/public/recipient_keys.php:1): restituisce le chiavi pubbliche dei destinatari richiesti
- [app/secret_service.php](/mnt/datas/capolavoro-info-2026/app/secret_service.php:109): session codes, chiavi pubbliche, secret e destinatari
- [app/auth.php](/mnt/datas/capolavoro-info-2026/app/auth.php:1): sessione sicura e gestione del `session_code`
- [app/csrf.php](/mnt/datas/capolavoro-info-2026/app/csrf.php:1): token CSRF

## Schema dati

### `session_codes`

- `session_code`: codice pubblico della sessione
- `public_key`: chiave pubblica del browser/sessione
- `last_seen_at`: ultima attivita'

### `secrets`

- metadati del secret
- `stored_name`: nome del file JSON cifrato
- `crypto_mode`: modalita' usata, attualmente `client_rsa_aes_gcm`

### `secret_recipients`

- relazione tra secret e destinatario
- `encrypted_aes_key`: chiave AES cifrata con la chiave pubblica del destinatario
- `has_opened`, `opened_at`

## Esecuzione locale

Esempio con Docker:

```bash
docker compose up --build
```

Servizi principali:

- app: `http://localhost:40044`
- adminer: `http://localhost:8081`
- MariaDB: porta `3307`

## Variabili ambiente

Attualmente servono soprattutto:

- `DB_HOST`
- `DB_NAME`
- `DB_USER`
- `DB_PASS`
- `DB_CHARSET`
- `APP_ENV`
- `ALLOW_INSECURE_HTTP`
- `TRUST_PROXY_HEADERS`

## Debug del flusso PKI

Per verificare il flusso server-side con molto log:

```bash
python3 scripts/debug_pki_flow.py --base-url http://127.0.0.1:40044
```

Oppure contro il dominio pubblico:

```bash
python3 scripts/debug_pki_flow.py --base-url https://secret.calimatteo.it
```

Lo script:

- apre due sessioni separate
- registra una chiave pubblica per mittente e destinatario
- verifica il lookup delle chiavi
- crea un secret di test
- verifica il payload restituito al destinatario

## Note didattiche

Il progetto e' volutamente semplice:

- niente account
- niente password utente per i secret
- chiavi private esportabili e salvate in `localStorage`
- un solo tipo di secret: testo

Non e' pensato come prodotto enterprise, ma come esercizio scolastico chiaro su:

- sessioni web
- controllo accessi
- PKI base
- cifratura ibrida client-side
- differenza tra server che trasporta dati cifrati e server che puo' leggere il plaintext
