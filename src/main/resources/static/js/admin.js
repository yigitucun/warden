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
            && !document.querySelector('script[src="/js/activity-metrics.min.js"]')) {
        const script = document.createElement('script');
        script.src = '/js/activity-metrics.min.js';
        script.defer = true;
        document.head.appendChild(script);
    }
    if (document.getElementById('branding-preview-root')) {
        if (window.wardenBrandingPreview && typeof window.wardenBrandingPreview.init === 'function') {
            window.wardenBrandingPreview.init();
        } else if (!document.querySelector('script[src="/js/branding-preview.js"]')) {
            const script = document.createElement('script');
            script.src = '/js/branding-preview.js';
            script.defer = true;
            document.head.appendChild(script);
        }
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

document.addEventListener('htmx:confirm', function (e) {
    if (!e.detail || !e.detail.question) return;
    e.preventDefault();
    const dialog = document.getElementById('warden-confirm-dialog');
    if (!dialog || typeof dialog.showModal !== 'function') {
        e.detail.issueRequest(true);
        return;
    }
    const desc = document.getElementById('warden-confirm-dialog-description');
    if (desc) desc.textContent = e.detail.question;
    const confirmBtn = dialog.querySelector('[data-confirm-ok]');
    const cancelBtn = dialog.querySelector('[data-confirm-cancel]');
    const cleanup = () => {
        confirmBtn?.removeEventListener('click', onConfirm);
        cancelBtn?.removeEventListener('click', onCancel);
        dialog.removeEventListener('cancel', onCancel);
    };
    const onConfirm = () => {
        cleanup();
        dialog.close();
        e.detail.issueRequest(true);
    };
    const onCancel = () => {
        cleanup();
        dialog.close();
    };
    confirmBtn?.addEventListener('click', onConfirm);
    cancelBtn?.addEventListener('click', onCancel);
    dialog.addEventListener('cancel', onCancel);
    dialog.showModal();
});
