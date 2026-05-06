document.addEventListener('click', function (event) {
    const target = event.target.closest('[data-confirm]');
    if (!target) {
        return;
    }

    const message = target.getAttribute('data-confirm') || 'Confermi questa operazione?';
    if (!window.confirm(message)) {
        event.preventDefault();
    }
});

document.querySelectorAll('.recipient-picker').forEach(function (picker) {
    const searchInput = picker.querySelector('.recipient-search');
    const resultsBox = picker.querySelector('.recipient-results');
    const selectedBox = picker.querySelector('.selected-recipients');
    const searchUrl = picker.dataset.searchUrl || 'search_users.php';
    const selectedUsers = {};
    let timer = null;

    function renderSelected() {
        selectedBox.innerHTML = '';

        Object.keys(selectedUsers).forEach(function (id) {
            const user = selectedUsers[id];

            const item = document.createElement('span');
            item.className = 'selected-recipient';

            const text = document.createElement('span');
            text.textContent = user.username + ' (' + user.email + ')';

            const removeButton = document.createElement('button');
            removeButton.type = 'button';
            removeButton.textContent = 'x';
            removeButton.setAttribute('aria-label', 'Rimuovi destinatario');
            removeButton.addEventListener('click', function () {
                delete selectedUsers[id];
                renderSelected();
            });

            const hiddenInput = document.createElement('input');
            hiddenInput.type = 'hidden';
            hiddenInput.name = 'recipients[]';
            hiddenInput.value = id;

            item.appendChild(text);
            item.appendChild(removeButton);
            item.appendChild(hiddenInput);
            selectedBox.appendChild(item);
        });
    }

    function renderResults(users) {
        resultsBox.innerHTML = '';

        if (!users.length) {
            resultsBox.innerHTML = '<p class="muted">Nessun utente trovato.</p>';
            return;
        }

        users.forEach(function (user) {
            const button = document.createElement('button');
            button.type = 'button';
            button.className = 'recipient-result';
            button.textContent = user.username + ' - ' + user.email;

            button.addEventListener('click', function () {
                selectedUsers[user.id] = user;
                searchInput.value = '';
                resultsBox.innerHTML = '';
                renderSelected();
                searchInput.focus();
            });

            resultsBox.appendChild(button);
        });
    }

    searchInput.addEventListener('input', function () {
        const query = searchInput.value.trim();
        clearTimeout(timer);

        if (query.length < 2) {
            resultsBox.innerHTML = '<p class="muted">Scrivi almeno 2 caratteri.</p>';
            return;
        }

        timer = setTimeout(function () {
            const url = searchUrl + '?q=' + encodeURIComponent(query);
            fetch(url, {headers: {'Accept': 'application/json'}})
                .then(function (response) {
                    return response.json();
                })
                .then(function (users) {
                    renderResults(users);
                })
                .catch(function () {
                    resultsBox.innerHTML = '<p class="muted">Ricerca non disponibile.</p>';
                });
        }, 250);
    });
});
