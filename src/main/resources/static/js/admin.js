document.addEventListener('click', function (e) {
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
        if (form && typeof window.wardenOpenConfirmDialog === 'function') {
            window.wardenOpenConfirmDialog({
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
        return;
    }
    document.querySelectorAll('details[data-sidebar-popover][open]').forEach(details => {
        if (!details.contains(e.target)) {
            details.removeAttribute('open');
        }
    });
});

document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('details[data-sidebar-popover][open]').forEach(details => {
        details.removeAttribute('open');
    });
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

function initLazyAdminModules() {
    if (typeof window.wardenEnsureScript !== 'function') return;
    const initBasecoat = () => {
        if (window.basecoat && typeof window.basecoat.initAll === 'function') {
            window.basecoat.initAll();
        }
    };
    if (document.querySelector('div.select:not([data-select-initialized])')) {
        window.wardenEnsureScript('/js/select.min.js', initBasecoat);
    }
    if (document.querySelector('.dropdown-menu:not([data-dropdown-menu-initialized])')) {
        window.wardenEnsureScript('/js/dropdown-menu.min.js', initBasecoat);
    }
    if (document.getElementById('activity-chart-data')
            && (!window.basecoat || typeof window.basecoat.chart !== 'function')) {
        window.wardenEnsureScript('/js/activity-metrics.min.js');
    }
    if (document.getElementById('branding-preview-root')) {
        if (window.wardenBrandingPreview && typeof window.wardenBrandingPreview.init === 'function') {
            window.wardenBrandingPreview.init();
        } else {
            window.wardenEnsureScript('/js/branding-preview.js', () => {
                if (window.wardenBrandingPreview && typeof window.wardenBrandingPreview.init === 'function') {
                    window.wardenBrandingPreview.init();
                }
            });
        }
    }
}

document.addEventListener('DOMContentLoaded', function () {
    syncClientTypeFields(document.querySelector('[data-client-type-toggle]'));
});

document.addEventListener('htmx:afterSwap', function () {
    syncClientTypeFields(document.querySelector('[data-client-type-toggle]'));
    initLazyAdminModules();
});

document.addEventListener('change', function (e) {
    const clientTypeSelect = e.target?.closest?.('[data-client-type-toggle]');
    if (clientTypeSelect) {
        syncClientTypeFields(clientTypeSelect);
        return;
    }
    const select = e.target?.closest?.('[data-realm-selector]');
    if (!select) return;
    const form = select.closest('form');
    if (!form) return;
    if (typeof form.requestSubmit === 'function') {
        form.requestSubmit();
    } else {
        form.submit();
    }
});
