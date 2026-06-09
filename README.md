# Secure Secret Sharing

Applicazione PHP didattica per condividere testi segreti con **cifratura end-to-end reale lato client**.

Il progetto non usa account, email o password applicative. Ogni visitatore riceve una sessione temporanea con un `session_code`. Quel codice viene condiviso con il mittente, che puo' inviare un secret solo a destinatari che hanno una sessione attiva e una chiave pubblica registrata.
