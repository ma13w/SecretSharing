# Aggiornamento per modalita' E2E semplice

Questo documento descrive **il modo piu' semplice e didattico** per trasformare il progetto attuale in una variante con **cifratura end-to-end reale**, in cui il server non possa leggere il contenuto dei secret.

L'obiettivo non e' costruire un sistema crittografico perfetto da produzione enterprise, ma ottenere un modello:

- facile da capire
- implementabile senza stravolgere tutto il progetto
- coerente con un contesto scolastico
- davvero end-to-end dal punto di vista del contenuto

## 1. Obiettivo preciso

Il risultato finale deve essere questo:

- il **mittente** cifra il testo **nel browser**
- il **destinatario** decifra il testo **nel browser**
- il **server** salva solo dati cifrati
- il **server** continua a gestire routing, destinatari, scadenza, revoca, sessioni e permessi
- il **server non conosce**:
  - plaintext
  - password del secret
  - chiave finale di cifratura/decifratura

## 2. Punto fondamentale

Per avere E2E vero, il server non deve mai ricevere:

- il testo in chiaro
- la password usata per cifrare
- una chiave derivata dalla password

Se il server vede uno di questi elementi, allora il sistema non e' davvero end-to-end.

Per questo motivo, la soluzione piu' semplice **non** e':

- combinare password + `session_crypto_secret` sul server
- far cifrare il server

Perche' in quel caso il server vede ancora il plaintext o la chiave.

## 3. Strategia piu' semplice

La soluzione consigliata e' questa:

## Modello

- `session_code` resta il meccanismo per scegliere il destinatario
- il contenuto viene cifrato dal browser del mittente
- il contenuto viene decifrato dal browser del destinatario
- il server conserva il ciphertext e i metadati necessari alla decifratura client-side

## Password

Il mittente inserisce una password breve o passphrase.

Il browser del mittente:

1. genera un `salt` casuale
2. deriva una chiave con `PBKDF2`
3. genera un `iv`
4. cifra il testo con `AES-GCM`
5. invia al server solo il risultato cifrato

Il browser del destinatario:

1. scarica i dati cifrati
2. chiede la password
3. deriva la stessa chiave con lo stesso `salt`
4. decifra il contenuto localmente

## 4. Scelta tecnica consigliata

Per semplicita' didattica, usare:

- `PBKDF2` per derivare la chiave dalla password
- `AES-GCM` per cifrare il contenuto
- `Web Crypto API` del browser per fare tutto lato client

Questa e' la scelta piu' facile perche':

- non richiede librerie JS esterne obbligatorie
- e' supportata nativamente dai browser moderni
- e' piu' facile da spiegare rispetto a un sistema con vere chiavi pubbliche client-side

## 5. Nuovo flusso applicativo

## 5.1 Creazione del secret

Flusso desiderato:

1. il mittente apre `create_text_secret.php`
2. scrive:
   - testo segreto
   - destinatari
   - password del secret
   - eventuale scadenza
   - eventuale max download
3. JavaScript intercetta il submit
4. JavaScript cifra il testo nel browser
5. il form invia al server:
   - ciphertext
   - salt
   - iv
   - algoritmo/modalita'
   - metadati
   - destinatari
6. il server salva tutto senza conoscere il contenuto

## 5.2 Lettura del secret

1. il destinatario apre `view_secret.php`
2. il server verifica che sia autorizzato
3. il server restituisce solo dati cifrati
4. il browser chiede la password
5. JavaScript decifra in locale
6. il plaintext viene mostrato solo nel browser

## 6. Cosa resta uguale

Queste parti possono restare quasi identiche:

- sessioni PHP
- `session_code`
- TTL dei codici
- revoca
- limiti download
- dashboard
- tabella `secret_recipients`
- controlli autorizzativi
- cleanup

Queste parti cambiano:

- cifratura contenuto
- decifratura contenuto
- struttura del payload salvato
- pagina di visualizzazione del testo

## 7. Modifiche al database

Il modo piu' semplice e' riutilizzare la tabella `secrets` cambiando il significato di alcuni campi e aggiungendone altri.

## Aggiunte consigliate a `secrets`

Aggiungere campi come:

```sql
ALTER TABLE secrets
  ADD COLUMN crypto_mode VARCHAR(32) NOT NULL DEFAULT 'client_pbkdf2_aes_gcm',
  ADD COLUMN crypto_salt VARCHAR(255) NOT NULL AFTER auth_tag,
  ADD COLUMN kdf_iterations INT UNSIGNED NOT NULL DEFAULT 310000 AFTER crypto_salt;
```

### Significato

- `crypto_mode`: identifica il formato di cifratura
- `crypto_salt`: salt base64 usato da PBKDF2
- `kdf_iterations`: numero iterazioni PBKDF2

I campi gia' esistenti possono essere riusati cosi':

- `stored_name`: file che contiene il ciphertext
- `iv`: IV base64 generato client-side
- `auth_tag`: puo' restare come campo separato solo se scegli di salvarlo separato
- `sha256_hash`: in modalita' E2E conviene usarlo per hash del ciphertext oppure lasciarlo opzionale

## Variante ancora piu' semplice

Per ridurre i cambiamenti, puoi salvare tutto il payload cifrato come JSON dentro il file `stored_name`, per esempio:

```json
{
  "version": 1,
  "crypto_mode": "client_pbkdf2_aes_gcm",
  "salt": "...",
  "iv": "...",
  "ciphertext": "..."
}
```

In questo caso il DB continua a tenere soprattutto metadati, e il file cifrato diventa un contenitore JSON invece di puro blob binario.

Questa e' probabilmente la soluzione piu' facile da implementare.

## 8. Scelta consigliata per minimizzare il lavoro

### Consiglio pratico

La via piu' semplice e':

- salvare nel file su disco un JSON completo del payload cifrato
- usare il DB solo per metadati applicativi

Per esempio:

```json
{
  "version": 1,
  "crypto_mode": "client_pbkdf2_aes_gcm",
  "kdf": "PBKDF2-SHA-256",
  "iterations": 310000,
  "salt": "base64...",
  "iv": "base64...",
  "ciphertext": "base64..."
}
```

In questo schema:

- `stored_name` punta al file JSON
- `iv`, `auth_tag` e campi simili nel DB possono restare temporaneamente valorizzati con placeholder o essere lasciati coerenti per compatibilita'
- il parsing del payload avviene nel browser o nel server solo come passthrough

Meglio comunque aggiungere almeno:

- `crypto_mode`

cosi' l'app sa distinguere in futuro tra:

- secret legacy cifrati lato server
- secret nuovi cifrati lato client

## 9. Modifiche backend PHP

## 9.1 Nuova funzione di creazione

In `app/secret_service.php` conviene introdurre una nuova funzione tipo:

```php
function create_client_encrypted_text_secret_for_code(
    $ownerSessionCode,
    $clientEncryptedPayloadJson,
    array $recipientCodes,
    $expiresAt,
    $maxDownloads
)
```

Questa funzione deve:

1. validare che il payload JSON sia presente
2. generare `stored_name`
3. salvare il JSON in `storage/encrypted_files/`
4. creare il record in `secrets`
5. creare i record in `secret_recipients`

### Differenza rispetto a oggi

Non deve:

- ricevere il plaintext
- chiamare `encrypt_content_aes_gcm()`
- generare chiavi AES lato PHP
- usare `encrypt_aes_key_for_crypto_secret()`

## 9.2 `secret_recipients`

Per la versione piu' semplice puoi anche:

- lasciare `secret_recipients` quasi invariata
- non usare piu' `encrypted_aes_key` come chiave per destinatario reale

Hai due opzioni:

### Opzione A: compatibilita' veloce

Continui a riempire `encrypted_aes_key` con un placeholder, per esempio:

- stringa fissa tipo `client-side-e2e`

Questa opzione e' sporca ma molto facile.

### Opzione B: schema piu' corretto

Modifichi la colonna:

```sql
ALTER TABLE secret_recipients
  MODIFY encrypted_aes_key TEXT NULL;
```

E in modalita' E2E la lasci `NULL`.

Didatticamente questa e' la scelta migliore.

## 9.3 Download / visualizzazione

`public/download.php` non deve piu' decifrare lato server.

In modalita' E2E deve invece:

- verificare permessi
- incrementare il download_count
- leggere il file JSON
- restituirlo al browser

Per esempio come:

- `application/json`

oppure incorporandolo in `view_secret.php`.

## 10. Modifiche frontend

Questa e' la parte piu' importante.

## 10.1 Campo password nel form

In `public/create_text_secret.php` aggiungere:

- campo password
- eventuale conferma password

Esempio:

```html
<label>Password del secret
    <input type="password" name="secret_passphrase" id="secret_passphrase" required>
</label>
```

Questa password **non deve essere inviata al server**.

## 10.2 Submit intercettato da JavaScript

Il form non deve spedire subito `secret_text`.

JavaScript deve:

1. leggere il testo
2. leggere la password
3. generare salt e iv
4. derivare la chiave con PBKDF2
5. cifrare con AES-GCM
6. serializzare il payload in JSON
7. sostituire il contenuto del form
8. inviare il payload cifrato al posto del testo in chiaro

## 10.3 Web Crypto API

La logica JS puo' essere:

```js
const encoder = new TextEncoder();
const passwordKey = await crypto.subtle.importKey(
  "raw",
  encoder.encode(password),
  "PBKDF2",
  false,
  ["deriveKey"]
);

const aesKey = await crypto.subtle.deriveKey(
  {
    name: "PBKDF2",
    salt,
    iterations: 310000,
    hash: "SHA-256"
  },
  passwordKey,
  {
    name: "AES-GCM",
    length: 256
  },
  false,
  ["encrypt", "decrypt"]
);

const ciphertextBuffer = await crypto.subtle.encrypt(
  { name: "AES-GCM", iv },
  aesKey,
  encoder.encode(plaintext)
);
```

## 10.4 Gestione del form

La soluzione piu' semplice e':

- lasciare il `textarea` visibile per l'utente
- aggiungere un campo hidden tipo `encrypted_payload`
- prima del submit JS lo riempie
- JS svuota `secret_text`

Poi il server:

- ignora `secret_text`
- usa `encrypted_payload`

## 11. Modifica della lettura

## 11.1 Nuovo comportamento di `view_secret.php`

Quando il secret e' E2E:

- il server mostra i metadati
- non mostra il plaintext
- mostra un form con password
- JavaScript scarica o riceve il payload cifrato
- JavaScript tenta la decifratura

## 11.2 Nuova UX minima

Interfaccia semplice:

- bottone `Apri secret`
- modale o form con campo password
- bottone `Decifra`
- area dove mostrare il testo se la password e' corretta

## 11.3 Errori

Se la password e' errata:

- `crypto.subtle.decrypt()` fallisce
- mostri messaggio: `Password errata o contenuto alterato`

## 12. Come convivere con i secret legacy

Per non rompere i secret esistenti, serve una distinzione netta.

Aggiungi in `secrets` un campo:

```sql
ALTER TABLE secrets
  ADD COLUMN crypto_mode VARCHAR(32) NOT NULL DEFAULT 'server_recipient_wrapped';
```

Modalita' possibili:

- `server_recipient_wrapped`
- `client_pbkdf2_aes_gcm`

In base a `crypto_mode`:

- il backend sa come trattare il secret
- la UI sa se usare decrypt lato server o lato browser

Questa e' una modifica molto importante per non distruggere la compatibilita'.

## 13. Vantaggi di questa soluzione

- molto piu' facile di una vera PKI client-side
- il server non vede il plaintext
- il server non conosce la password
- riusa quasi tutta l'architettura attuale
- ottimo valore didattico

## 14. Limiti di questa soluzione

Questa soluzione e' semplice, ma ha limiti chiari:

- la sicurezza dipende dalla password scelta dall'utente
- un attaccante che ruba ciphertext e salt puo' fare brute force offline
- non c'e' scambio automatico di chiavi per destinatario
- la password deve essere condivisa fuori banda tra mittente e destinatario

Quindi:

- e' buona per scuola
- e' buona per dimostrare E2E reale
- non e' il massimo modello possibile

## 15. Perche' non usare il `session_crypto_secret` per la via facile

La tua idea iniziale era:

- prendere `session_crypto_secret`
- aggiungere una password come padding o sale
- cifrare cosi'

Il problema e' che, se il server fa questa operazione, allora il server conosce:

- il segreto sessione
- la password o materiale sufficiente a derivare la chiave
- il plaintext

Quindi non ottieni E2E.

Per ottenere E2E con un meccanismo collegato a `session_crypto_secret`, bisognerebbe fare un modello piu' complesso:

- chiave privata solo nel browser
- chiave pubblica salvata sul server
- wrapping della chiave AES nel browser del mittente
- unwrap solo nel browser del destinatario

Questo pero' e' molto piu' difficile.

## 16. Piano minimo di implementazione

Ordine consigliato:

1. aggiungere `crypto_mode` a `secrets`
2. scegliere se salvare payload JSON nel file
3. aggiungere campo password nel form di creazione
4. scrivere JS di cifratura con Web Crypto API
5. creare nuova funzione PHP che salva payload client-side senza ricifrare
6. aggiornare `view_secret.php` per modalita' E2E
7. aggiornare `download.php` per restituire payload invece di plaintext
8. mantenere compatibilita' con i secret legacy

## 17. Schema pratico consigliato

Il modo piu' pulito e semplice e':

### Creazione

- browser cifra
- server salva JSON cifrato su disco

### Lettura

- server autorizza
- browser riceve JSON
- browser chiede password
- browser decifra

### Routing

- `session_code` continua a decidere chi puo' accedere

### E2E

- la password resta fuori dal server

## 18. Esempio di payload finale

Esempio da salvare nel file:

```json
{
  "version": 1,
  "crypto_mode": "client_pbkdf2_aes_gcm",
  "kdf": {
    "name": "PBKDF2",
    "hash": "SHA-256",
    "iterations": 310000,
    "salt_b64": "..."
  },
  "cipher": {
    "name": "AES-GCM",
    "iv_b64": "..."
  },
  "ciphertext_b64": "..."
}
```

Questo payload e' autosufficiente per la decifratura, tranne la password che conoscono solo mittente e destinatario.

## 19. Conclusione

Se vuoi ottenere **veramente** un comportamento end-to-end nel modo piu' facile possibile su questo progetto, la strada giusta e':

- lasciare al server la gestione applicativa
- spostare la cifratura del contenuto nel browser
- usare una password condivisa fuori banda
- salvare solo ciphertext e metadati crittografici

Questa e' la modifica didatticamente piu' semplice, con il miglior rapporto tra:

- facilita' di implementazione
- chiarezza concettuale
- risultato reale di confidenzialita' verso il server

## 20. Passo successivo consigliato

Se vuoi trasformare davvero questa idea in sviluppo concreto, il passo successivo e' scrivere un secondo documento con:

- patch SQL precisa
- elenco file da toccare
- esempi di codice JS pronti
- nuova logica PHP file per file
- compatibilita' con i secret esistenti

Quello sarebbe il documento ideale prima di implementare davvero la feature.
