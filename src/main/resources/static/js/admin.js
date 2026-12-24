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
        return;
    }
    const proxyTab = e.target?.closest?.('[data-proxy-tab]');
    if (proxyTab) {
        const container = proxyTab.closest('[data-proxy-tabs]');
        if (container) {
            const target = proxyTab.dataset.proxyTab;
            container.querySelectorAll('[data-proxy-tab]').forEach(btn => {
                const active = btn.dataset.proxyTab === target;
                btn.dataset.active = active ? 'true' : 'false';
                btn.setAttribute('aria-selected', active ? 'true' : 'false');
            });
            let activeCode = '';
            container.querySelectorAll('[data-proxy-panel]').forEach(panel => {
                const active = panel.dataset.proxyPanel === target;
                panel.classList.toggle('hidden', !active);
                if (active) {
                    activeCode = panel.querySelector('code')?.textContent || panel.textContent || '';
                }
            });
            const proxyCopyBtn = container.querySelector('[data-proxy-copy]');
            if (proxyCopyBtn && activeCode) {
                proxyCopyBtn.dataset.copyValue = activeCode;
            }
        }
        return;
    }
    const confirmSubmitBtn = e.target?.closest?.('[data-confirm-submit]');
    if (confirmSubmitBtn) {
        const form = confirmSubmitBtn.closest('form');
        const dropdown = confirmSubmitBtn.closest('.dropdown-menu');
        if (dropdown) {
            dropdown.querySelector('[aria-expanded]')?.setAttribute('aria-expanded', 'false');
            dropdown.querySelector('[data-popover]')?.setAttribute('aria-hidden', 'true');
        }
        if (form) {
            openConfirmDialog({
                title: confirmSubmitBtn.dataset.confirmTitle,
                message: confirmSubmitBtn.dataset.confirmMessage,
                confirmLabel: confirmSubmitBtn.dataset.confirmAction,
                onConfirm: () => form.submit()
            });
        }
        return;
    }
    const toggleBtn = e.target?.closest?.('[data-sidebar-toggle]');
    if (toggleBtn) {
        document.getElementById('sidebar')?.toggle?.();
    }
});

function syncClientTypeFields(select) {
    if (!select) return;
    const isPublic = select.value === 'public';
    const authMethods = document.getElementById('create-auth-methods');
    if (authMethods) authMethods.classList.toggle('hidden', isPublic);
    if (isPublic) {
        const requirePkce = document.getElementById('create-require-pkce');
        if (requirePkce) requirePkce.checked = true;
    }
}

document.addEventListener('DOMContentLoaded', function () {
    syncClientTypeFields(document.querySelector('[data-client-type-toggle]'));
});

document.addEventListener('htmx:afterSwap', function () {
    if (window.basecoat && typeof window.basecoat.initAll === 'function') {
        window.basecoat.initAll();
    }
    syncClientTypeFields(document.querySelector('[data-client-type-toggle]'));
    if (document.getElementById('activity-chart-data')
            && (!window.basecoat || typeof window.basecoat.chart !== 'function')
            && !document.querySelector('script[src^="/js/activity-metrics.min.js"]')) {
        const script = document.createElement('script');
        script.src = '/js/activity-metrics.min.js';
        script.defer = true;
        document.head.appendChild(script);
    }
    if (document.getElementById('branding-preview-root')) {
        if (window.wardenBrandingPreview && typeof window.wardenBrandingPreview.init === 'function') {
            window.wardenBrandingPreview.init();
        } else if (!document.querySelector('script[src^="/js/branding-preview.js"]')) {
            const script = document.createElement('script');
            script.src = '/js/branding-preview.js';
            script.defer = true;
            document.head.appendChild(script);
        }
    }
    if (document.querySelector('[data-admin-passkeys], [data-passkey-account]')
            && !document.querySelector('script[src^="/js/passkeys.js"]')) {
        const script = document.createElement('script');
        script.src = '/js/passkeys.js';
        script.defer = true;
        document.head.appendChild(script);
    }
});

document.addEventListener('change', function (e) {
    const clientTypeSelect = e.target?.closest?.('[data-client-type-toggle]');
    if (clientTypeSelect) {
        syncClientTypeFields(clientTypeSelect);
        return;
    }
    const select = e.target?.closest?.('[data-realm-selector], [data-auto-submit="true"]');
    if (!select) return;
    const form = select.closest('form');
    if (!form) return;
    if (typeof form.requestSubmit === 'function') {
        form.requestSubmit();
    } else {
        form.submit();
    }
});

function openConfirmDialog({ title, message, confirmLabel, onConfirm }) {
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

document.addEventListener('htmx:confirm', function (e) {
    if (!e.detail || !e.detail.question) return;
    e.preventDefault();
    openConfirmDialog({
        message: e.detail.question,
        onConfirm: () => e.detail.issueRequest(true)
    });
});
