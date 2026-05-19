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
        } else {
            window.prompt('Copia questo link:', text);
        }
        return;
    }

    const confirmTarget = event.target.closest('[data-confirm]');
    if (!confirmTarget) {
        return;
    }

    const message = confirmTarget.getAttribute('data-confirm') || 'Confermi questa operazione?';
    if (!window.confirm(message)) {
        event.preventDefault();
    }
});

function uint8ArrayToBase64(value) {
    let binary = '';
    const bytes = new Uint8Array(value);
    for (let i = 0; i < bytes.length; i += 1) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary);
}

function base64ToUint8Array(value) {
    const binary = window.atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

function getSessionCode() {
    return document.body ? (document.body.getAttribute('data-session-code') || '') : '';
}

function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? (meta.getAttribute('content') || '') : '';
}

function setStatus(node, message) {
    if (node) {
        node.textContent = message;
    }
}

function keyStorageKey(sessionCode) {
    return 'sss-keypair-' + sessionCode;
}

function parseApiError(bodyText, fallbackMessage) {
    if (!bodyText) {
        return fallbackMessage;
    }

    try {
        const data = JSON.parse(bodyText);
        if (data && typeof data.error === 'string' && data.error) {
            return data.error;
        }
    } catch (error) {
        return bodyText;
    }

    return fallbackMessage;
}

async function readApiError(response, fallbackMessage) {
    try {
        const bodyText = await response.text();
        return parseApiError(bodyText, fallbackMessage);
    } catch (error) {
        return fallbackMessage;
    }
}

async function exportKeyToBase64(format, key) {
    const exported = await window.crypto.subtle.exportKey(format, key);
    return uint8ArrayToBase64(exported);
}

async function importPublicKey(publicKeyBase64) {
    return window.crypto.subtle.importKey('spki', base64ToUint8Array(publicKeyBase64), {
        name: 'RSA-OAEP',
        hash: 'SHA-256'
    }, false, ['encrypt']);
}

async function importPrivateKey(privateKeyBase64) {
    return window.crypto.subtle.importKey('pkcs8', base64ToUint8Array(privateKeyBase64), {
        name: 'RSA-OAEP',
        hash: 'SHA-256'
    }, false, ['decrypt']);
}

async function loadOrCreateKeyPair(sessionCode) {
    const stored = window.localStorage.getItem(keyStorageKey(sessionCode));
    if (stored) {
        const parsed = JSON.parse(stored);
        if (parsed.publicKey && parsed.privateKey) {
            return parsed;
        }
    }

    const keyPair = await window.crypto.subtle.generateKey({
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256'
    }, true, ['encrypt', 'decrypt']);

    const pair = {
        publicKey: await exportKeyToBase64('spki', keyPair.publicKey),
        privateKey: await exportKeyToBase64('pkcs8', keyPair.privateKey)
    };

    window.localStorage.setItem(keyStorageKey(sessionCode), JSON.stringify(pair));
    return pair;
}

async function ensureLocalKeyPair() {
    const sessionCode = getSessionCode();
    const csrfToken = getCsrfToken();

    if (!sessionCode || !csrfToken || !window.crypto || !window.crypto.subtle) {
        return null;
    }

    const pair = await loadOrCreateKeyPair(sessionCode);
    const response = await window.fetch('session_key.php', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
        },
        body: new URLSearchParams({
            csrf_token: csrfToken,
            public_key: pair.publicKey
        }).toString()
    });

    if (!response.ok) {
        throw new Error(await readApiError(response, 'Registrazione chiave pubblica fallita.'));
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
            csrf_token: getCsrfToken(),
            recipient_codes: recipientCodes
        }).toString()
    });

    if (!response.ok) {
        throw new Error(await readApiError(response, 'Impossibile recuperare le chiavi pubbliche dei destinatari.'));
    }

    const data = await response.json();
    return data.keys || {};
}

async function encryptSecretInBrowser(plaintext, recipientPublicKeys) {
    const aesKey = await window.crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const rawAesKey = await window.crypto.subtle.exportKey('raw', aesKey);
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, aesKey, new TextEncoder().encode(plaintext));

    const wrappedKeys = {};
    for (const recipientCode of Object.keys(recipientPublicKeys)) {
        const publicKey = await importPublicKey(recipientPublicKeys[recipientCode]);
        const wrappedKey = await window.crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawAesKey);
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
    const privateKey = await importPrivateKey(privateKeyBase64);
    const rawAesKey = await window.crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, base64ToUint8Array(payload.encrypted_aes_key));
    const aesKey = await window.crypto.subtle.importKey('raw', rawAesKey, { name: 'AES-GCM' }, false, ['decrypt']);
    const plaintextBuffer = await window.crypto.subtle.decrypt({
        name: 'AES-GCM',
        iv: base64ToUint8Array(payload.iv)
    }, aesKey, base64ToUint8Array(payload.ciphertext));

    return new TextDecoder().decode(plaintextBuffer);
}

async function createEncryptedSecret(form) {
    const textField = form.querySelector('[name="secret_text"]');
    const recipientField = form.querySelector('[name="recipient_codes"]');
    const payloadField = form.querySelector('[name="client_encrypted_payload"]');
    const statusField = form.querySelector('[data-e2e-status]');
    const submitButton = form.querySelector('button[type="submit"]');

    const plaintext = textField ? textField.value.trim() : '';
    const recipientCodes = recipientField ? recipientField.value.trim() : '';

    if (!plaintext) {
        setStatus(statusField, 'Inserisci un testo da cifrare.');
        return;
    }

    if (!recipientCodes) {
        setStatus(statusField, 'Inserisci almeno un destinatario.');
        return;
    }

    setStatus(statusField, 'Cifratura nel browser in corso...');
    if (submitButton) {
        submitButton.disabled = true;
    }

    try {
        await ensureLocalKeyPair();
        const recipientPublicKeys = await fetchRecipientPublicKeys(recipientCodes);
        if (!Object.keys(recipientPublicKeys).length) {
            throw new Error('Nessun destinatario ha ancora una chiave pubblica disponibile.');
        }

        const payload = await encryptSecretInBrowser(plaintext, recipientPublicKeys);
        if (payloadField) {
            payloadField.value = JSON.stringify(payload);
        }
        if (textField) {
            textField.value = '';
        }
        form.submit();
    } catch (error) {
        window.console.error('Errore creazione secret PKI:', error);
        setStatus(statusField, (error && error.message) ? error.message : 'Errore PKI durante la cifratura client-side.');
        if (submitButton) {
            submitButton.disabled = false;
        }
    }
}

async function decryptSecret(button) {
    const container = button.closest('[data-e2e-view]');
    if (!container) {
        return;
    }

    const output = container.querySelector('[data-secret-output]');
    const statusField = container.querySelector('[data-e2e-status]');
    const csrfField = container.querySelector('[data-csrf-token]');
    const secretId = container.getAttribute('data-secret-id') || '';

    setStatus(statusField, 'Download del payload cifrato...');
    button.disabled = true;

    try {
        const pair = await ensureLocalKeyPair();
        const response = await window.fetch('download.php', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
            },
            body: new URLSearchParams({
                id: secretId,
                csrf_token: csrfField ? csrfField.value : ''
            }).toString()
        });

        if (!response.ok) {
            throw new Error(await readApiError(response, 'Risposta non valida dal server.'));
        }

        const payload = await response.json();
        setStatus(statusField, 'Decifratura locale in corso...');

        const plaintext = await decryptSecretInBrowser(payload, pair.privateKey);
        if (output) {
            output.hidden = false;
            output.textContent = plaintext;
        }
        setStatus(statusField, 'Testo decifrato solo nel browser.');
    } catch (error) {
        window.console.error('Errore apertura secret PKI:', error);
        setStatus(statusField, (error && error.message) ? error.message : 'Chiave privata locale mancante o secret non decifrabile in questo browser.');
    } finally {
        button.disabled = false;
    }
}

document.addEventListener('DOMContentLoaded', function () {
    ensureLocalKeyPair().catch(function () {
        // Ignora: eventuali errori PKI vengono mostrati nei flussi che la usano.
    });
});

document.addEventListener('submit', function (event) {
    const form = event.target.closest('[data-e2e-create-form]');
    if (!form) {
        return;
    }

    event.preventDefault();
    createEncryptedSecret(form);
});

document.addEventListener('click', function (event) {
    const button = event.target.closest('[data-decrypt-secret]');
    if (!button) {
        return;
    }

    decryptSecret(button);
});
