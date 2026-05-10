Questa cartella contiene i certificati TLS usati dal container Apache.

- In sviluppo locale, se `server.crt` e `server.key` mancano, il container genera un certificato self-signed semplice.
- In produzione devi montare certificati reali con questi nomi:
  - `server.crt`
  - `server.key`
