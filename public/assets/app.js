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
