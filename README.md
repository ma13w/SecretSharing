# Secure Secret Sharing

Applicazione PHP didattica per condividere **testi segreti** tra sessioni temporanee identificate da un codice casuale.

Il progetto non usa account utente, email o password. L'identita' applicativa coincide con una sessione PHP rafforzata, a cui viene associato un `session_code` temporaneo. Un utente puo' ricevere un secret solo se possiede una sessione attiva con il codice destinatario corretto.

Il repository contiene:

- backend PHP 8.2 su Apache
- database MariaDB
- cifratura del contenuto con AES-256-GCM
- wrapping della chiave AES per destinatario con libsodium
- protezioni base di sicurezza: CSRF, session hardening, TTL dei codici sessione, revoca, controllo integrita'

## 1. Scopo del progetto

L'applicazione serve a condividere un testo sensibile con uno o piu' destinatari senza salvare il contenuto in chiaro nel database o nello storage.

Il modello e' questo:

1. un utente apre il sito
2. il server crea una sessione PHP e le assegna un codice temporaneo
3. quel codice viene condiviso con il mittente
4. il mittente scrive un testo segreto e indica uno o piu' codici destinatari
5. il server cifra il testo
6. il server cifra la chiave del testo separatamente per ogni destinatario
7. ogni destinatario autorizzato puo' aprire il secret solo dalla propria sessione attiva

Non esiste autenticazione nominale dell'utente. Il sistema e' pensato come esercizio didattico su:

- sessioni applicative
- crittografia ibrida
- controllo accessi
- gestione del ciclo di vita dei secret
- sicurezza del trasporto e della sessione

## 2. Architettura generale

## Componenti

- `public/`: entry point HTTP e pagine dell'app
- `app/`: logica applicativa, sicurezza, accesso DB, cifratura
- `sql/schema.sql`: schema iniziale MariaDB
- `storage/encrypted_files/`: file cifrati salvati su disco
- `docker/`: configurazione Docker/Apache/PHP
- `docker-compose.yml`: servizi locali

## Stack applicativo

- PHP 8.2
- Apache HTTP Server
- MariaDB 11
- OpenSSL per AES-GCM
- libsodium per sealing delle chiavi
- PDO per l'accesso al database

## Flusso di deployment reale

Nel tuo setup di produzione il flusso e':

`client -> Cloudflare proxy -> Caddy sul server -> container app`

Questa distinzione e' importante:

- il container PHP non e' il punto pubblico principale
- il TLS pubblico termina normalmente su Caddy
- l'app deve capire che la richiesta originaria era HTTPS anche se il container riceve HTTP dal reverse proxy
- per questo esiste `TRUST_PROXY_HEADERS`

Nel repository e' presente anche configurazione Apache con virtual host HTTPS, utile per ambienti standalone o locali, ma nel deployment reale dietro Caddy il punto rilevante resta il reverse proxy.

## 3. Concetti principali del modello applicativo

## 3.1 Sessione PHP

Ogni visitatore riceve una sessione PHP. La sessione contiene almeno:

- `session_code`: codice pubblico da condividere
- `session_crypto_secret`: segreto privato della sessione, usato per derivare le chiavi crittografiche del destinatario
- `fingerprint`: hash derivato dallo User-Agent
- `session_initialized`: flag interna per la rigenerazione iniziale dell'ID PHP

La sessione non rappresenta un account persistente. E' un'identita' temporanea.

## 3.2 Session code

Il `session_code` e' il riferimento pubblico usato dai mittenti per indirizzare un secret a una sessione.

Caratteristiche:

- lunghezza: 16 caratteri
- alfabeto: `A-Z` e `2-7`
- formato logico base32-like
- generato casualmente dal server

Il codice e' visibile all'utente, ma **non** e' sufficiente da solo a decifrare un secret. Per leggere un secret serve anche la sessione attiva con il relativo `session_crypto_secret`.

## 3.3 Session crypto secret

`session_crypto_secret` e' un segreto casuale base64 associato alla sessione e mai esposto nell'interfaccia.

Serve per:

- derivare deterministicamente una coppia di chiavi pubblica/privata tramite Argon2id + libsodium
- permettere la cifratura della chiave AES del secret per ciascun destinatario

In pratica:

- il codice sessione identifica il destinatario
- il `session_crypto_secret` rende possibile la decifrazione della chiave del contenuto

## 3.4 Secret

Nel codice attuale il progetto gestisce **solo secret testuali**.

Un secret e':

- un blocco di testo inviato dal mittente
- cifrato lato server
- associato a uno o piu' destinatari
- eventualmente limitato da scadenza temporale o numero massimo di download

## 4. Flusso funzionale completo

## 4.1 Prima visita

Quando un utente apre il sito:

1. `start_secure_session()` applica la policy di trasporto e sessione
2. PHP apre la sessione
3. se la sessione e' nuova, viene rigenerato l'ID PHP
4. viene verificato o inizializzato il fingerprint
5. `ensure_current_session_code()` genera un nuovo `session_code` se manca o se non e' piu' attivo
6. `touch_session_code()` aggiorna il record nel database con `last_seen_at = NOW()`

Risultato:

- l'utente ha un'identita' temporanea
- vede il proprio codice sessione in dashboard

## 4.2 Condivisione del codice

Il destinatario comunica il proprio `session_code` al mittente tramite un canale esterno.

Il pulsante "Condividi" in dashboard copia un link del tipo:

`/create_text_secret.php?to=CODICE`

Quel link non autentica nulla. Serve solo a precompilare il form del mittente con il codice destinatario.

## 4.3 Creazione di un secret

In [public/create_text_secret.php](/mnt/datas/capolavoro-info-2026/public/create_text_secret.php:14):

1. il form richiede:
   - testo segreto
   - uno o piu' codici destinatari
   - scadenza opzionale
   - limite download opzionale
2. il token CSRF viene verificato
3. il testo viene validato
4. i codici destinatari vengono normalizzati e deduplicati
5. `create_text_secret_for_code()` delega a `create_secret_with_recipients()`

## 4.4 Salvataggio di un secret

In [app/secret_service.php](/mnt/datas/capolavoro-info-2026/app/secret_service.php:318):

1. viene generato un nome file casuale
2. il contenuto viene cifrato con AES-256-GCM
3. il ciphertext viene scritto in `storage/encrypted_files/`
4. parte una transazione DB
5. viene inserita la riga principale in `secrets`
6. per ogni destinatario:
   - si verifica che il codice sia ancora attivo
   - si recupera il `session_crypto_secret` del destinatario
   - si cifra la chiave AES per quel destinatario
   - si inserisce una riga in `secret_recipients`
7. la transazione viene confermata

Se qualcosa fallisce:

- la transazione viene annullata
- il file cifrato appena creato viene rimosso

Questo evita file orfani in caso di errore applicativo.

## 4.5 Visualizzazione del dettaglio

In [public/view_secret.php](/mnt/datas/capolavoro-info-2026/public/view_secret.php:13):

- il proprietario puo' vedere metadati e destinatari
- un destinatario puo' vedere il secret solo se compare nella tabella `secret_recipients`
- lo stato del secret viene calcolato dinamicamente

Stati possibili:

- `Attivo`
- `Revocato`
- `Scaduto`
- `Limite download raggiunto`

## 4.6 Apertura del contenuto

In [public/download.php](/mnt/datas/capolavoro-info-2026/public/download.php:28):

1. si verifica CSRF
2. si verifica che la sessione corrente sia destinataria del secret
3. si verifica che il secret sia ancora disponibile
4. si legge il ciphertext da disco
5. si recupera la chiave AES cifrata per quel destinatario
6. si decifra la chiave AES usando `session_crypto_secret`
7. si decifra il contenuto con AES-GCM
8. si verifica l'hash SHA-256 del plaintext
9. si aggiorna il contatore download e l'apertura del destinatario
10. il testo viene emesso con `Content-Type: text/plain`

## 4.7 Revoca

In [public/delete_secret.php](/mnt/datas/capolavoro-info-2026/public/delete_secret.php:19):

- solo il proprietario puo' revocare
- la revoca imposta `is_revoked = 1`
- i destinatari non possono piu' scaricare il contenuto

La revoca non cancella automaticamente il record storico dal database.

## 4.8 Logout e nuova identita'

In [app/auth.php](/mnt/datas/capolavoro-info-2026/app/auth.php:174):

- il logout elimina il `session_code` dal database
- svuota `$_SESSION`
- invalida il cookie
- distrugge la sessione PHP

Alla visita successiva nasce una nuova identita':

- nuovo session ID PHP
- nuovo `session_code`
- nuovo `session_crypto_secret`

## 5. Sistema crittografico

Il progetto usa una **cifratura ibrida**.

Il contenuto vero e proprio viene cifrato con una chiave simmetrica casuale. Quella chiave viene poi cifrata separatamente per ciascun destinatario.

## 5.1 Cifratura del contenuto

In [app/crypto.php](/mnt/datas/capolavoro-info-2026/app/crypto.php:8):

- viene generata una chiave AES casuale di 32 byte
- viene generato un IV casuale di 12 byte
- il plaintext viene cifrato con `AES-256-GCM`
- viene prodotto un authentication tag di 16 byte

Output della cifratura:

- `ciphertext` binario
- `key` AES raw
- `iv` in base64
- `auth_tag` in base64

Perche' AES-GCM:

- garantisce confidenzialita'
- garantisce autenticita' del contenuto
- il decrypt fallisce se ciphertext, IV, tag o chiave non coincidono

## 5.2 Integrita' aggiuntiva con SHA-256

Oltre al tag GCM, il sistema salva anche:

- `sha256_hash` del plaintext

Questo permette un controllo applicativo ulteriore dopo la decifrazione.

Non sostituisce GCM, ma aggiunge un check esplicito sul contenuto restituito.

## 5.3 Derivazione delle chiavi del destinatario

In [app/crypto.php](/mnt/datas/capolavoro-info-2026/app/crypto.php:76):

1. dal `session_crypto_secret` viene derivato un seed con `sodium_crypto_pwhash`
2. l'algoritmo usato e' `Argon2id`
3. il salt deriva da `APP_SECRET_KEY`
4. dal seed viene costruita una keypair `crypto_box`

Quindi ogni sessione ha una coppia di chiavi derivata in modo deterministico dal proprio segreto di sessione.

## 5.4 Cifratura della chiave AES per destinatario

In [app/crypto.php](/mnt/datas/capolavoro-info-2026/app/crypto.php:97):

- il server prende la chiave AES del contenuto
- usa la public key derivata del destinatario
- cifra la chiave con `sodium_crypto_box_seal`

Il risultato viene salvato in `secret_recipients.encrypted_aes_key`.

Solo una sessione che possiede lo stesso `session_crypto_secret` del destinatario puo' ricostruire la keypair e aprire la sealed box.

## 5.5 Cosa e' protetto e cosa no

Protetto:

- contenuto del secret a riposo
- chiave AES del contenuto
- segreto crittografico della sessione nel database

Non protetto o solo parzialmente protetto:

- il server applicativo vede il plaintext durante la creazione e durante la lettura
- il codice sessione e' un identificatore pubblico, non un segreto
- chi controlla completamente il server puo' comunque compromettere il sistema

Questo progetto **non** e' end-to-end encryption tra browser. E' cifratura lato server con compartimentazione per destinatario.

## 6. Persistenza e storage

## 6.1 Database

Il database contiene:

- sessioni attive e loro segreti cifrati
- metadati dei secret
- associazioni tra secret e destinatari

## 6.2 File system

Il contenuto cifrato non viene salvato nel database, ma su disco in:

- `storage/encrypted_files/`

Il nome del file e' casuale e non deriva dal nome logico mostrato all'utente.

## 6.3 Perche' separare DB e file

Questa separazione ha alcuni vantaggi didattici:

- il DB tiene i metadati
- il file system tiene il payload cifrato
- e' piu' semplice simulare cleanup e orfani
- si evidenzia la differenza tra metadati applicativi e contenuto protetto

## 7. Schema dati dettagliato

## 7.1 Tabella `session_codes`

Definita in [sql/schema.sql](/mnt/datas/capolavoro-info-2026/sql/schema.sql:6).

Campi:

- `session_code`: chiave primaria, codice pubblico della sessione
- `crypto_secret_enc`: `session_crypto_secret` cifrato
- `crypto_secret_iv`: IV usato per cifrare il segreto di sessione
- `crypto_secret_tag`: tag GCM del segreto di sessione
- `kek_version`: versione della key-encryption-key
- `last_seen_at`: timestamp ultimo utilizzo

Ruolo:

- rappresenta le identita' sessione ancora potenzialmente attive
- permette di verificare TTL e validita'
- conserva il segreto della sessione in forma cifrata

## 7.2 Tabella `secrets`

Campi principali:

- `id`: identificatore del secret
- `owner_session_code`: codice del mittente
- `original_name`: nome logico mostrato all'utente
- `stored_name`: nome del file cifrato su disco
- `type`: nel codice attuale vale solo `text`
- `mime_type`: tipo MIME logico
- `size_bytes`: dimensione del plaintext
- `iv`: IV AES del contenuto
- `auth_tag`: tag GCM del contenuto
- `sha256_hash`: hash del plaintext
- `expires_at`: scadenza opzionale
- `max_downloads`: limite opzionale di download
- `download_count`: conteggio complessivo aperture
- `is_revoked`: flag di revoca
- `created_at`: timestamp creazione

Questa tabella **non** contiene il plaintext.

## 7.3 Tabella `secret_recipients`

Campi principali:

- `id`
- `secret_id`
- `recipient_code`
- `encrypted_aes_key`
- `has_opened`
- `opened_at`

Ruolo:

- rappresenta il mapping molti-a-molti tra secret e destinatari
- salva una copia cifrata della chiave AES per ciascun destinatario
- traccia se il destinatario ha gia' aperto il secret

## 7.4 Vincoli e integrita'

Vincoli presenti:

- `session_code` come primary key
- `stored_name` univoco
- `secret_id + recipient_code` univoco
- foreign key da `secret_recipients.secret_id` a `secrets.id`

Indice aggiuntivo utile:

- `idx_session_codes_last_seen_at`

Serve per rendere efficiente il cleanup delle sessioni scadute.

## 8. Sicurezza applicativa

## 8.1 Trasporto HTTPS

L'app distingue sviluppo e produzione tramite:

- `APP_ENV`
- `ALLOW_INSECURE_HTTP`
- `TRUST_PROXY_HEADERS`

In produzione:

- le richieste non HTTPS vengono redirette a HTTPS
- il cookie di sessione e' `Secure`

Dietro reverse proxy:

- `is_https_request()` puo' fidarsi di `X-Forwarded-Proto`
- ma solo se `TRUST_PROXY_HEADERS=true`

Nel deployment con Cloudflare e Caddy questa variabile e' appropriata solo se il traffico verso il container passa esclusivamente attraverso proxy controllati.

## 8.2 Hardening della sessione PHP

In [app/auth.php](/mnt/datas/capolavoro-info-2026/app/auth.php:83) vengono impostate policy come:

- `session.use_strict_mode=1`
- `session.use_only_cookies=1`
- `session.cookie_httponly=1`
- `session.cookie_samesite=Lax`
- `session.sid_length=48`
- `session.sid_bits_per_character=6`

Questo riduce rischio di:

- session fixation
- riuso di ID non emessi dal server
- esposizione del cookie a JavaScript

## 8.3 Fingerprint di sessione

La sessione salva un fingerprint calcolato sullo User-Agent normalizzato.

Se cambia:

- la sessione viene invalidata
- il codice applicativo viene eliminato
- l'utente viene rediretto a una sessione nuova

E' una difesa debole ma utile contro riuso banale di una sessione rubata.

## 8.4 CSRF

In [app/csrf.php](/mnt/datas/capolavoro-info-2026/app/csrf.php:1):

- ogni form POST include un token CSRF
- il token viene salvato in sessione
- la verifica usa `hash_equals`

Operazioni protette:

- creazione secret
- download/visualizzazione testo
- revoca

## 8.5 Scadenza reale dei codici sessione

La costante `SESSION_CODE_TTL_SECONDS` vale 1800 secondi, cioe' 30 minuti.

Un codice e' considerato attivo solo se:

- esiste in `session_codes`
- `last_seen_at` e' entro la finestra TTL

Funzioni rilevanti in [app/secret_service.php](/mnt/datas/capolavoro-info-2026/app/secret_service.php:65):

- `delete_session_code()`
- `purge_expired_session_codes()`
- `is_session_code_active()`
- `find_active_session_crypto_secret_by_code()`

Effetti pratici:

- un codice inattivo non puo' ricevere nuovi secret
- il logout lo rimuove subito
- il cleanup elimina i record scaduti

## 8.6 Controllo accessi

Le autorizzazioni non dipendono da ruoli utente, ma da relazioni applicative:

- proprietario: `owner_session_code == current session code`
- destinatario: esiste una riga in `secret_recipients` con il codice corrente

Questa logica e' applicata nelle pagine operative prima di mostrare o scaricare il contenuto.

## 8.7 Revoca, scadenza e limiti download

Un secret diventa non disponibile se:

- `is_revoked = 1`
- `expires_at < now()`
- `download_count >= max_downloads`

La funzione `secret_status()` centralizza questa logica.

## 8.8 Cleanup

Ad ogni richiesta utile viene eseguito un cleanup opportunistico:

- rimozione dei codici sessione scaduti
- tentativo di rimozione dei file dei secret scaduti

Nota tecnica importante:

- `purge_expired_secret_files()` rimuove i file scaduti dallo storage
- non elimina automaticamente la riga corrispondente in `secrets`
- il secret resta quindi storicamente visibile come scaduto, ma il payload su disco puo' non essere piu' disponibile

Questa scelta e' coerente con un contesto didattico, ma in un sistema reale andrebbe definita una strategia piu' esplicita di retention.

## 9. Configurazione applicativa

## Variabili ambiente principali

- `DB_HOST`
- `DB_NAME`
- `DB_USER`
- `DB_PASS`
- `DB_CHARSET`
- `APP_ENV`
- `ALLOW_INSECURE_HTTP`
- `TRUST_PROXY_HEADERS`
- `APP_SECRET_KEY`
- `SESSION_SECRET_KEK`

## Significato

### `APP_SECRET_KEY`

Segreto applicativo usato per derivare il salt di Argon2id impiegato nella generazione deterministica della keypair del destinatario.

Deve essere:

- lungo
- casuale
- stabile nel tempo
- identico su tutte le istanze che devono poter leggere i secret esistenti

### `SESSION_SECRET_KEK`

Segreto usato per derivare la chiave con cui viene cifrato `session_crypto_secret` dentro `session_codes`.

Se cambia:

- i `session_crypto_secret` gia' salvati non sono piu' decifrabili
- le sessioni attive memorizzate nel DB diventano inutilizzabili

### `TRUST_PROXY_HEADERS`

Se vero, l'app puo' considerare `X-Forwarded-Proto: https` come prova che la richiesta originale era HTTPS.

Va abilitato solo se il container non e' raggiungibile direttamente da client arbitrari oppure se l'infrastruttura filtra i client in modo stretto.

## 10. Avvio in locale

## Requisiti

- PHP 8.2+
- estensioni PDO MySQL, OpenSSL, Sodium
- MariaDB attivo

## Modalita' PHP built-in server

Esempio:

```bash
APP_ENV=development \
ALLOW_INSECURE_HTTP=true \
APP_SECRET_KEY='cambia-questa-chiave' \
SESSION_SECRET_KEK='cambia-anche-questa' \
php -S localhost:8000 -t public
```

In questa modalita':

- il traffico puo' restare HTTP
- i cookie `Secure` non vengono forzati
- la modalita' e' adatta solo a sviluppo controllato

## 11. Avvio con Docker

Il file [docker-compose.yml](/mnt/datas/capolavoro-info-2026/docker-compose.yml:1) avvia:

- `app`
- `db`
- `adminer`

Comando:

```bash
docker compose up --build
```

Con la configurazione attuale del repository:

- l'app e' pubblicata su `40044:80`
- MariaDB e' pubblicato su `3307:3306`
- Adminer e' pubblicato su `8081:8080`

Questo significa che **nel compose attuale il traffico applicativo entra in HTTP sulla porta 40044**.

Nel tuo deployment reale, pero', l'accesso pubblico avviene correttamente tramite:

- Cloudflare
- Caddy
- reverse proxy verso `localhost:40044`

Questa e' la configurazione coerente con il server che stai usando ora.

## 12. Reverse proxy e produzione

Per un setup come il tuo:

1. Cloudflare espone il dominio pubblico
2. Caddy termina TLS sul server
3. Caddy inoltra verso `localhost:40044`
4. il container PHP riceve richieste reverse-proxied

In questo scenario:

- `TRUST_PROXY_HEADERS=true` ha senso
- Caddy deve inviare `X-Forwarded-Proto https`
- l'app considerera' sicure le richieste originarie

Se il container fosse invece esposto direttamente a Internet, fidarsi di `X-Forwarded-Proto` sarebbe piu' rischioso.

## 13. Limitazioni attuali del progetto

- non esistono account persistenti
- non esiste recupero di identita'
- la perdita della sessione implica perdita dell'identita' applicativa
- il sistema cifra lato server, non end-to-end nel browser
- il progetto gestisce solo testi, non upload file reali
- il cleanup dei secret scaduti rimuove i file ma non ripulisce automaticamente le righe DB
- non esiste rate limiting
- non esiste audit trail avanzato
- non esiste rotazione automatica delle chiavi

## 14. Estensioni possibili

Evoluzioni tecniche ragionevoli:

- supporto reale a file binari
- upload chunked
- cancellazione completa dei secret scaduti anche dal DB
- rotazione di `SESSION_SECRET_KEK` con `kek_version` effettivamente usato
- scadenza esplicita lato destinatario
- audit log
- rate limiting per POST e download
- firma applicativa dei metadati
- cifratura end-to-end lato client

## 15. Mappa dei file principali

- [app/auth.php](/mnt/datas/capolavoro-info-2026/app/auth.php:1): sessioni, HTTPS, logout, fingerprint
- [app/config.php](/mnt/datas/capolavoro-info-2026/app/config.php:1): costanti e variabili ambiente
- [app/crypto.php](/mnt/datas/capolavoro-info-2026/app/crypto.php:1): AES-GCM, Argon2id, Sodium
- [app/secret_service.php](/mnt/datas/capolavoro-info-2026/app/secret_service.php:1): logica dei secret e dei codici sessione
- [app/db.php](/mnt/datas/capolavoro-info-2026/app/db.php:1): connessione PDO
- [app/csrf.php](/mnt/datas/capolavoro-info-2026/app/csrf.php:1): token CSRF
- [app/helpers.php](/mnt/datas/capolavoro-info-2026/app/helpers.php:1): helper UI e validazioni
- [public/index.php](/mnt/datas/capolavoro-info-2026/public/index.php:1): home
- [public/dashboard.php](/mnt/datas/capolavoro-info-2026/public/dashboard.php:1): panoramica sessione e secret
- [public/create_text_secret.php](/mnt/datas/capolavoro-info-2026/public/create_text_secret.php:1): creazione del secret
- [public/view_secret.php](/mnt/datas/capolavoro-info-2026/public/view_secret.php:1): dettaglio e controlli accesso
- [public/download.php](/mnt/datas/capolavoro-info-2026/public/download.php:1): decifratura e output del testo
- [public/delete_secret.php](/mnt/datas/capolavoro-info-2026/public/delete_secret.php:1): revoca
- [sql/schema.sql](/mnt/datas/capolavoro-info-2026/sql/schema.sql:1): schema database
- [docker/apache/000-default.conf](/mnt/datas/capolavoro-info-2026/docker/apache/000-default.conf:1): virtual host Apache
- [docker/php/Dockerfile](/mnt/datas/capolavoro-info-2026/docker/php/Dockerfile:1): immagine PHP/Apache
- [docker/php/entrypoint.sh](/mnt/datas/capolavoro-info-2026/docker/php/entrypoint.sh:1): bootstrap container

## 16. Riassunto tecnico finale

Questa applicazione implementa un modello di condivisione di testi segreti basato su sessioni temporanee, dove:

- l'identita' e' la sessione
- il routing del secret avviene tramite `session_code`
- la decifratura e' possibile solo con il `session_crypto_secret` corretto
- il contenuto e' cifrato con AES-256-GCM
- la chiave del contenuto e' cifrata per destinatario con libsodium
- i secret hanno stato, scadenza, revoca e limiti di download
- i codici sessione scadono davvero lato server

E' un progetto didattico ben adatto a studiare la differenza tra:

- identificatore pubblico e segreto privato
- trasporto sicuro e protezione a riposo
- contenuto cifrato e metadati in chiaro
- sessione PHP e identita' applicativa
