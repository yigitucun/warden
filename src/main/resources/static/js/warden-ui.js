function wardenCopy(btn) {
    const value = btn?.dataset?.copyValue;
    if (!value || !navigator.clipboard) return;
    navigator.clipboard.writeText(value).then(() => {
        const live = document.getElementById('warden-live-region');
        const copiedLabel = btn.dataset.copiedLabel || 'Copied';
        const origTitle = btn.dataset.origTitle ?? btn.getAttribute('title') ?? '';
        btn.dataset.origTitle = origTitle;
        btn.setAttribute('title', copiedLabel);
        btn.dataset.copied = 'true';
        if (live) live.textContent = copiedLabel;
        clearTimeout(btn._copyTimer);
        btn._copyTimer = setTimeout(() => {
            btn.setAttribute('title', btn.dataset.origTitle || '');
            delete btn.dataset.copied;
        }, 1500);
    });
}

function wardenOpenConfirmDialog({ title, message, confirmLabel, onConfirm }) {
    const dialog = document.getElementById('warden-confirm-dialog');
    if (!dialog || typeof dialog.showModal !== 'function') {
        onConfirm();
        return;
    }
    const titleEl = document.getElementById('warden-confirm-dialog-title');
    const descEl = document.getElementById('warden-confirm-dialog-description');
    const confirmBtn = dialog.querySelector('[data-confirm-ok]');
    const cancelBtn = dialog.querySelector('[data-confirm-cancel]');

    const origTitle = titleEl ? titleEl.textContent : '';
    const origConfirmLabel = confirmBtn ? confirmBtn.textContent : '';

    if (titleEl && title) titleEl.textContent = title;
    if (descEl) descEl.textContent = message || '';
    if (confirmBtn && confirmLabel) confirmBtn.textContent = confirmLabel;

    const cleanup = () => {
        confirmBtn?.removeEventListener('click', handleConfirm);
        cancelBtn?.removeEventListener('click', handleCancel);
        dialog.removeEventListener('cancel', handleCancel);
        dialog.removeEventListener('click', handleBackdropClick);
        if (titleEl) titleEl.textContent = origTitle;
        if (confirmBtn) confirmBtn.textContent = origConfirmLabel;
    };
    const handleConfirm = () => {
        cleanup();
        dialog.close();
        onConfirm();
    };
    const handleCancel = () => {
        cleanup();
        if (dialog.open) dialog.close();
    };
    const handleBackdropClick = (event) => {
        if (event.target === dialog) {
            handleCancel();
        }
    };

    confirmBtn?.addEventListener('click', handleConfirm);
    cancelBtn?.addEventListener('click', handleCancel);
    dialog.addEventListener('cancel', handleCancel);
    dialog.addEventListener('click', handleBackdropClick);
    dialog.showModal();
}

function wardenEnsureScript(prefix, onLoaded) {
    const existing = document.querySelector(`script[src^="${prefix}"]`);
    if (existing) {
        if (typeof onLoaded === 'function' && existing.dataset.loaded === 'true') {
            onLoaded();
        }
        return;
    }
    const script = document.createElement('script');
    script.src = prefix;
    script.defer = true;
    script.addEventListener('load', () => {
        script.dataset.loaded = 'true';
        if (typeof onLoaded === 'function') {
            onLoaded();
        }
    });
    document.head.appendChild(script);
}

window.wardenCopy = wardenCopy;
window.wardenOpenConfirmDialog = wardenOpenConfirmDialog;
window.wardenEnsureScript = wardenEnsureScript;

document.addEventListener('click', function (e) {
    const passwordToggleBtn = e.target?.closest?.('[data-password-toggle]');
    if (passwordToggleBtn) {
        const targetId = passwordToggleBtn.dataset.passwordToggle;
        const input = targetId ? document.getElementById(targetId) : null;
        if (input && (input.type === 'password' || input.type === 'text')) {
            const revealing = input.type === 'password';
            input.type = revealing ? 'text' : 'password';
            passwordToggleBtn.setAttribute('aria-pressed', revealing ? 'true' : 'false');
            const label = revealing
                ? (passwordToggleBtn.dataset.hideLabel || 'Hide password')
                : (passwordToggleBtn.dataset.showLabel || 'Show password');
            passwordToggleBtn.setAttribute('aria-label', label);
            passwordToggleBtn.setAttribute('title', label);
            passwordToggleBtn.dataset.visible = revealing ? 'true' : 'false';
        }
        return;
    }
    const copyBtn = e.target?.closest?.('[data-copy-value]');
    if (copyBtn) {
        wardenCopy(copyBtn);
    }
});

document.addEventListener('change', function (e) {
    const autoSubmit = e.target?.closest?.('[data-auto-submit="true"]');
    if (!autoSubmit) return;
    const form = autoSubmit.closest('form');
    if (!form) return;
    if (typeof form.requestSubmit === 'function') {
        form.requestSubmit();
    } else {
        form.submit();
    }
});

document.addEventListener('htmx:afterSwap', function () {
    if (window.basecoat && typeof window.basecoat.initAll === 'function') {
        window.basecoat.initAll();
    }
    if (document.querySelector('[data-admin-passkeys], [data-passkey-account]')) {
        wardenEnsureScript('/js/passkeys.js');
    }
});

document.addEventListener('htmx:confirm', function (e) {
    if (!e.detail || !e.detail.question) return;
    e.preventDefault();
    wardenOpenConfirmDialog({
        message: e.detail.question,
        onConfirm: () => e.detail.issueRequest(true)
    });
});
