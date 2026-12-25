function showCopied(btn) {
    if (!btn) return;
    var oldHtml = btn.innerHTML;
    btn.innerHTML = '<i class="bi bi-check-lg"></i> הועתק!';
    btn.classList.add('btn-success');
    setTimeout(function () {
        btn.innerHTML = oldHtml;
        btn.classList.remove('btn-success');
    }, 2000);
}

function fallbackCopy(text, btn) {
    var tempInput = document.createElement('textarea');
    tempInput.value = text;
    document.body.appendChild(tempInput);
    tempInput.select();
    document.execCommand('copy');
    document.body.removeChild(tempInput);
    showCopied(btn);
}

function copyToClipboard(text, btn) {
    if (!navigator.clipboard) {
        fallbackCopy(text, btn);
        return;
    }
    navigator.clipboard.writeText(text).then(function () {
        showCopied(btn);
    }).catch(function () {
        fallbackCopy(text, btn);
    });
}

document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-copy-text]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var text = btn.getAttribute('data-copy-text') || '';
            copyToClipboard(text, btn);
        });
    });

    document.querySelectorAll('[data-fill-admin]').forEach(function (btn) {
        btn.addEventListener('click', function () {
            var usernameInput = document.getElementById('username');
            var passwordInput = document.getElementById('password');
            if (usernameInput) {
                usernameInput.value = btn.getAttribute('data-fill-username') || 'admin_cyber';
            }
            if (passwordInput) {
                passwordInput.value = btn.getAttribute('data-fill-password') || 'Cyber@2026Admin!';
            }
        });
    });

    document.querySelectorAll('[data-confirm-message]').forEach(function (el) {
        el.addEventListener('click', function (event) {
            var message = el.getAttribute('data-confirm-message');
            if (message && !window.confirm(message)) {
                event.preventDefault();
            }
        });
    });
});
