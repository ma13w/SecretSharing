document.addEventListener('click', function (event) {
    const copyButton = event.target.closest('[data-copy-text]');
    if (copyButton) {
        const text = copyButton.getAttribute('data-copy-text') || '';
        if (!text) {
            return;
        }

        const onSuccess = function () {
            const originalText = copyButton.textContent;
            copyButton.textContent = 'Link copiato';
            window.setTimeout(function () {
                copyButton.textContent = originalText;
            }, 1400);
        };

        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(onSuccess);
            return;
        }

        window.prompt('Copia questo link:', text);
        return;
    }

    const target = event.target.closest('[data-confirm]');
    if (!target) {
        return;
    }

    const message = target.getAttribute('data-confirm') || 'Confermi questa operazione?';
    if (!window.confirm(message)) {
        event.preventDefault();
    }
});

function uint8ArrayToBase64(value) {
    let binary = '';
    const bytes = new Uint8Array(value);

    for (let index = 0; index < bytes.length; index += 1) {
        binary += String.fromCharCode(bytes[index]);
    }

    return window.btoa(binary);
}

function base64ToUint8Array(value) {
    const binary = window.atob(value);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
}

function currentSessionCode() {
    return document.body ? (document.body.getAttribute('data-session-code') || '') : '';
}

function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute('content') || '') : '';
}

function keyStorageKey(sessionCode) {
    return 'sss-keypair-' + sessionCode;
}

async function readErrorMessage(response, fallbackMessage) {
    let bodyText = '';

    try {
        bodyText = await response.text();
    } catch (error) {
        return fallbackMessage;
    }

    if (!bodyText) {
        return fallbackMessage;
    }

    try {
        const data = JSON.parse(bodyText);
        if (data && typeof data.error === 'string' && data.error) {
            return data.error;
        }
    } catch (error) {
        // Il body non e JSON: uso il testo grezzo.
    }

    return bodyText;
}

async function exportPublicKeyToBase64(publicKey) {
    const exported = await window.crypto.subtle.exportKey('spki', publicKey);
    return uint8ArrayToBase64(exported);
}

async function exportPrivateKeyToBase64(privateKey) {
    const exported = await window.crypto.subtle.exportKey('pkcs8', privateKey);
    return uint8ArrayToBase64(exported);
}

async function importPublicKeyFromBase64(publicKeyBase64) {
    return window.crypto.subtle.importKey(
        'spki',
        base64ToUint8Array(publicKeyBase64),
        {
            name: 'RSA-OAEP',
            hash: 'SHA-256'
        },
        false,
        ['encrypt']
    );
}

async function importPrivateKeyFromBase64(privateKeyBase64) {
    return window.crypto.subtle.importKey(
        'pkcs8',
        base64ToUint8Array(privateKeyBase64),
        {
            name: 'RSA-OAEP',
            hash: 'SHA-256'
        },
        false,
        ['decrypt']
    );
}

async function loadStoredKeyPair(sessionCode) {
    const stored = window.localStorage.getItem(keyStorageKey(sessionCode));
    if (!stored) {
        return null;
    }

    const parsed = JSON.parse(stored);
    if (!parsed.publicKey || !parsed.privateKey) {
        return null;
    }

    return {
        publicKeyBase64: parsed.publicKey,
        privateKeyBase64: parsed.privateKey,
        publicKey: await importPublicKeyFromBase64(parsed.publicKey),
        privateKey: await importPrivateKeyFromBase64(parsed.privateKey)
    };
}

async function generateAndStoreKeyPair(sessionCode) {
    const keyPair = await window.crypto.subtle.generateKey(
        {
            name: 'RSA-OAEP',
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256'
        },
        true,
        ['encrypt', 'decrypt']
    );
    const publicKeyBase64 = await exportPublicKeyToBase64(keyPair.publicKey);
    const privateKeyBase64 = await exportPrivateKeyToBase64(keyPair.privateKey);

    window.localStorage.setItem(keyStorageKey(sessionCode), JSON.stringify({
        publicKey: publicKeyBase64,
        privateKey: privateKeyBase64
    }));

    return {
        publicKeyBase64: publicKeyBase64,
        privateKeyBase64: privateKeyBase64,
        publicKey: keyPair.publicKey,
        privateKey: keyPair.privateKey
    };
}

async function ensureLocalKeyPair() {
    const sessionCode = currentSessionCode();
    const token = csrfToken();

    if (!sessionCode || !token || !window.crypto || !window.crypto.subtle) {
        return null;
    }

    let pair = await loadStoredKeyPair(sessionCode);
    if (!pair) {
        pair = await generateAndStoreKeyPair(sessionCode);
    }

    const body = new URLSearchParams({
        csrf_token: token,
        public_key: pair.publicKeyBase64
    });

    const response = await window.fetch('session_key.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
        },
        body: body.toString()
    });

    if (!response.ok) {
        throw new Error(await readErrorMessage(response, 'Registrazione chiave pubblica fallita.'));
    }

    return pair;
}

async function fetchRecipientPublicKeys(recipientCodes) {
    const response = await window.fetch('recipient_keys.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
        },
        body: new URLSearchParams({
            csrf_token: csrfToken(),
            recipient_codes: recipientCodes
        }).toString()
    });

    if (!response.ok) {
        throw new Error(await readErrorMessage(response, 'Impossibile recuperare le chiavi pubbliche dei destinatari.'));
    }

    const data = await response.json();
    return data.keys || {};
}

async function encryptSecretInBrowser(plaintext, recipientPublicKeys) {
    const aesKey = await window.crypto.subtle.generateKey(
        {
            name: 'AES-GCM',
            length: 256
        },
        true,
        ['encrypt', 'decrypt']
    );
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await window.crypto.subtle.encrypt(
        {
            name: 'AES-GCM',
            iv: iv
        },
        aesKey,
        new TextEncoder().encode(plaintext)
    );
    const rawAesKey = await window.crypto.subtle.exportKey('raw', aesKey);
    const wrappedKeys = {};

    for (const recipientCode of Object.keys(recipientPublicKeys)) {
        const publicKey = await importPublicKeyFromBase64(recipientPublicKeys[recipientCode]);
        const wrappedKey = await window.crypto.subtle.encrypt(
            {
                name: 'RSA-OAEP'
            },
            publicKey,
            rawAesKey
        );
        wrappedKeys[recipientCode] = uint8ArrayToBase64(wrappedKey);
    }

    return {
        version: 1,
        crypto_mode: 'client_rsa_aes_gcm',
        key_wrap: 'RSA-OAEP',
        cipher: 'AES-GCM',
        iv: uint8ArrayToBase64(iv),
        ciphertext: uint8ArrayToBase64(ciphertext),
        wrapped_keys: wrappedKeys
    };
}

async function decryptSecretInBrowser(payload, privateKeyBase64) {
    const privateKey = await importPrivateKeyFromBase64(privateKeyBase64);
    const iv = base64ToUint8Array(payload.iv);
    const ciphertext = base64ToUint8Array(payload.ciphertext);
    const rawAesKey = await window.crypto.subtle.decrypt(
        {
            name: 'RSA-OAEP'
        },
        privateKey,
        base64ToUint8Array(payload.encrypted_aes_key)
    );
    const aesKey = await window.crypto.subtle.importKey(
        'raw',
        rawAesKey,
        {
            name: 'AES-GCM'
        },
        false,
        ['decrypt']
    );
    const plaintextBuffer = await window.crypto.subtle.decrypt(
        {
            name: 'AES-GCM',
            iv: iv
        },
        aesKey,
        ciphertext
    );

    return new TextDecoder().decode(plaintextBuffer);
}

document.addEventListener('DOMContentLoaded', function () {
    ensureLocalKeyPair().catch(function () {
        // Il messaggio verra mostrato nelle pagine che usano davvero la PKI.
    });
});

document.addEventListener('submit', function (event) {
    const form = event.target.closest('[data-e2e-create-form]');
    if (!form) {
        return;
    }

    event.preventDefault();

    const textField = form.querySelector('[name="secret_text"]');
    const recipientField = form.querySelector('[name="recipient_codes"]');
    const payloadField = form.querySelector('[name="client_encrypted_payload"]');
    const statusField = form.querySelector('[data-e2e-status]');
    const submitButton = form.querySelector('button[type="submit"]');
    const plaintext = textField ? textField.value.trim() : '';
    const recipientCodes = recipientField ? recipientField.value.trim() : '';

    if (!plaintext) {
        if (statusField) {
            statusField.textContent = 'Inserisci un testo da cifrare.';
        }
        return;
    }

    if (!recipientCodes) {
        if (statusField) {
            statusField.textContent = 'Inserisci almeno un destinatario.';
        }
        return;
    }

    if (statusField) {
        statusField.textContent = 'Cifratura nel browser in corso...';
    }

    if (submitButton) {
        submitButton.disabled = true;
    }

    ensureLocalKeyPair()
        .then(function () {
            return fetchRecipientPublicKeys(recipientCodes);
        })
        .then(function (recipientPublicKeys) {
            const uniqueRecipients = Object.keys(recipientPublicKeys);
            if (!uniqueRecipients.length) {
                throw new Error('Nessun destinatario ha ancora una chiave pubblica disponibile.');
            }
            return encryptSecretInBrowser(plaintext, recipientPublicKeys);
        })
        .then(function (payload) {
            if (payloadField) {
                payloadField.value = JSON.stringify(payload);
            }
            if (textField) {
                textField.value = '';
            }
            form.submit();
        })
        .catch(function (error) {
            window.console.error('Errore creazione secret PKI:', error);
            if (statusField) {
                statusField.textContent = error && error.message ? error.message : 'Errore PKI durante la cifratura client-side.';
            }
            if (submitButton) {
                submitButton.disabled = false;
            }
        });
});

document.addEventListener('click', function (event) {
    const button = event.target.closest('[data-decrypt-secret]');
    if (!button) {
        return;
    }

    const container = button.closest('[data-e2e-view]');
    if (!container) {
        return;
    }

    const output = container.querySelector('[data-secret-output]');
    const statusField = container.querySelector('[data-e2e-status]');
    const csrfField = container.querySelector('[data-csrf-token]');
    const secretId = container.getAttribute('data-secret-id') || '';

    if (statusField) {
        statusField.textContent = 'Download del payload cifrato...';
    }

    button.disabled = true;

    ensureLocalKeyPair()
        .then(function (pair) {
            return window.fetch('download.php', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
                },
                body: new URLSearchParams({
                    id: secretId,
                    csrf_token: csrfField ? csrfField.value : ''
                }).toString()
            }).then(function (response) {
                if (!response.ok) {
                    return readErrorMessage(response, 'Risposta non valida dal server.').then(function (message) {
                        throw new Error(message);
                    });
                }
                return response.json().then(function (payload) {
                    return {
                        payload: payload,
                        pair: pair
                    };
                });
            });
        })
        .then(function (data) {
            if (statusField) {
                statusField.textContent = 'Decifratura locale in corso...';
            }
            return decryptSecretInBrowser(data.payload, data.pair.privateKeyBase64);
        })
        .then(function (plaintext) {
            if (output) {
                output.hidden = false;
                output.textContent = plaintext;
            }
            if (statusField) {
                statusField.textContent = 'Testo decifrato solo nel browser.';
            }
        })
        .catch(function (error) {
            window.console.error('Errore apertura secret PKI:', error);
            if (statusField) {
                statusField.textContent = error && error.message ? error.message : 'Chiave privata locale mancante o secret non decifrabile in questo browser.';
            }
        })
        .finally(function () {
            button.disabled = false;
        });
});
