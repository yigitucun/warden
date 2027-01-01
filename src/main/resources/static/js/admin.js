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
            if (typeof dropdown.close === 'function') {
                dropdown.close(false);
            } else {
                dropdown.querySelector('[aria-expanded]')?.setAttribute('aria-expanded', 'false');
                dropdown.querySelector('[data-popover]')?.setAttribute('aria-hidden', 'true');
            }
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
    const openCommandBtn = e.target?.closest?.('[data-command-open]');
    if (openCommandBtn) {
        openWardenCommandPalette();
        return;
    }
    const openDialogBtn = e.target?.closest?.('[data-dialog-open]');
    if (openDialogBtn) {
        const dialogId = openDialogBtn.dataset.dialogOpen;
        const dialog = dialogId ? document.getElementById(dialogId) : null;
        if (dialog && typeof dialog.showModal === 'function') {
            openWardenDialog(dialog);
        }
        return;
    }
    const closeDialogBtn = e.target?.closest?.('[data-dialog-close]');
    if (closeDialogBtn) {
        const dialog = closeDialogBtn.closest('dialog');
        if (dialog && dialog.open) {
            dialog.close();
        }
        return;
    }
    const clearBtn = e.target?.closest?.('[data-multiselect-clear]');
    if (clearBtn) {
        const modal = clearBtn.closest('[data-multiselect-modal]');
        if (modal) {
            resetMultiselectSelection(modal);
        }
        return;
    }
    if (e.target && e.target.tagName === 'DIALOG'
            && (e.target.classList.contains('dialog') || e.target.classList.contains('command-dialog'))
            && e.target.open) {
        e.target.close();
        return;
    }
    document.querySelectorAll('details[data-sidebar-popover][open]').forEach(details => {
        if (!details.contains(e.target)) {
            details.removeAttribute('open');
        }
    });
});

let isMobileViewport = window.innerWidth < 768;

function enforceMobileSidebarClosed() {
    if (window.innerWidth >= 768) return;
    const sidebar = document.getElementById('sidebar');
    if (sidebar && sidebar.getAttribute('aria-hidden') !== 'true') {
        if (typeof sidebar.close === 'function') {
            sidebar.close();
        } else {
            sidebar.setAttribute('aria-hidden', 'true');
            sidebar.setAttribute('inert', '');
            document.querySelectorAll('button[aria-controls~="sidebar"]').forEach(btn => {
                btn.setAttribute('aria-expanded', 'false');
            });
        }
    }
}

window.addEventListener('resize', function () {
    const nowMobile = window.innerWidth < 768;
    if (!isMobileViewport && nowMobile) {
        enforceMobileSidebarClosed();
    }
    isMobileViewport = nowMobile;
}, { passive: true });

document.addEventListener('keydown', function (e) {
    if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
        if (document.getElementById('warden-command-dialog')) {
            e.preventDefault();
            toggleWardenCommandPalette();
        }
        return;
    }
    if (e.key !== 'Escape') return;
    document.querySelectorAll('details[data-sidebar-popover][open]').forEach(details => {
        details.removeAttribute('open');
    });
    const openDialog = document.querySelector('dialog.dialog[open], dialog.command-dialog[open]');
    if (openDialog) {
        e.preventDefault();
        openDialog.close();
    }
});

function syncCommandShortcutLabels() {
    const isApple = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');
    const label = isApple ? '⌘K' : 'Ctrl K';
    document.querySelectorAll('[data-command-shortcut]').forEach(el => {
        el.textContent = label;
    });
}

function closeHeaderPopovers(source) {
    document.dispatchEvent(new CustomEvent('basecoat:popover', { detail: { source: source || document.body } }));
}

function openWardenCommandPalette() {
    const dialog = document.getElementById('warden-command-dialog');
    if (!dialog || typeof dialog.showModal !== 'function') return;
    enforceMobileSidebarClosed();
    closeHeaderPopovers(dialog);
    const input = dialog.querySelector('#warden-command-input');
    const results = dialog.querySelector('#warden-command-results');
    if (input) input.value = '';
    if (results) results.replaceChildren();
    if (!dialog.open) {
        dialog.showModal();
    }
    const command = dialog.querySelector('.command');
    if (command && typeof command.refresh === 'function') {
        command.refresh();
    }
    if (input) {
        input.focus();
    }
}

function toggleWardenCommandPalette() {
    const dialog = document.getElementById('warden-command-dialog');
    if (!dialog) return;
    if (dialog.open) {
        dialog.close();
    } else {
        openWardenCommandPalette();
    }
}

document.addEventListener('input', function (e) {
    const cmdInput = e.target?.closest?.('#warden-command-input');
    if (!cmdInput) return;
    if (cmdInput.value.trim() === '') {
        const dialog = cmdInput.closest('#warden-command-dialog');
        const results = dialog?.querySelector('#warden-command-results');
        if (results) {
            results.replaceChildren();
        }
        const command = dialog?.querySelector('.command');
        if (command && typeof command.refresh === 'function') {
            command.refresh();
        }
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

function syncClientCreateConstraints(form) {
    if (!form) return;
    const ownership = form.querySelector('input[type="radio"][name="firstParty"]:checked');
    const requireConsent = form.querySelector('#create-require-consent');
    if (requireConsent && ownership) {
        const isThirdParty = ownership.value === 'false';
        if (isThirdParty) {
            requireConsent.checked = true;
            requireConsent.disabled = true;
        } else {
            requireConsent.disabled = false;
        }
    }
    const authMethod = form.querySelector('input[type="radio"][name="authenticationMethod"]:checked');
    const requirePkce = form.querySelector('#create-require-pkce');
    if (requirePkce && authMethod && authMethod.value === 'none') {
        requirePkce.checked = true;
    }
}

function applyApplicationTypePreset(select) {
    const form = select?.closest('form');
    if (!form) return;
    const presets = {
        REGULAR_WEB: { auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token'], pkce: true, defaultScopes: 'openid profile email' },
        SPA: { auth: 'none', grants: ['authorization_code', 'refresh_token'], pkce: true, defaultScopes: 'openid profile email' },
        NATIVE: { auth: 'none', grants: ['authorization_code', 'refresh_token'], pkce: true, defaultScopes: 'openid profile email' },
        M2M: { auth: 'client_secret_basic', grants: ['client_credentials'], pkce: false, defaultScopes: '' },
        GENERIC: { auth: 'client_secret_basic', grants: ['authorization_code', 'refresh_token'], pkce: true, defaultScopes: 'openid profile email' }
    };
    const preset = presets[select.value];
    if (!preset) return;

    const authRadio = form.querySelector(`input[type="radio"][name="authenticationMethod"][value="${preset.auth}"]`);
    if (authRadio) {
        authRadio.checked = true;
        authRadio.dispatchEvent(new Event('change', { bubbles: true }));
    }

    const grantSet = new Set(preset.grants);
    form.querySelectorAll('input[type="checkbox"][name="grantTypes"]').forEach((cb) => {
        cb.checked = grantSet.has(cb.value);
    });

    const requirePkce = form.querySelector('#create-require-pkce');
    if (requirePkce) requirePkce.checked = preset.pkce;

    const scopesInput = form.querySelector('#client-scopes');
    if (scopesInput) {
        const currentScopes = scopesInput.value.trim();
        if (preset.defaultScopes === '' && currentScopes === 'openid profile email') {
            scopesInput.value = '';
        } else if (preset.defaultScopes !== '' && currentScopes === '') {
            scopesInput.value = preset.defaultScopes;
        }
    }

    syncClientCreateConstraints(form);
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
    if (document.querySelector('[data-hub-preview-stage]')) {
        if (window.wardenBrandingHub && typeof window.wardenBrandingHub.init === 'function') {
            window.wardenBrandingHub.init();
        } else {
            window.wardenEnsureScript('/js/branding-hub.js', () => {
                if (window.wardenBrandingHub && typeof window.wardenBrandingHub.init === 'function') {
                    window.wardenBrandingHub.init();
                }
            });
        }
    }
}

function getMultiselectSet(modal) {
    if (!modal._wardenSelectedIds) {
        modal._wardenSelectedIds = new Set();
    }
    return modal._wardenSelectedIds;
}

function syncMultiselectUi(modal) {
    const selectedIds = getMultiselectSet(modal);
    const paramName = modal.dataset.multiselectParam || 'ids';
    const inputsHost = modal.querySelector('[data-multiselect-inputs]');
    if (inputsHost) {
        inputsHost.replaceChildren();
        selectedIds.forEach(id => {
            const input = document.createElement('input');
            input.type = 'hidden';
            input.name = paramName;
            input.value = id;
            inputsHost.appendChild(input);
        });
    }
    const count = selectedIds.size;
    const countEl = modal.querySelector('[data-multiselect-count]');
    if (countEl) {
        if (count === 0) {
            countEl.textContent = countEl.dataset.emptyLabel || '';
        } else {
            const tpl = countEl.dataset.labelTemplate || '{0} selected';
            countEl.textContent = tpl.replace('{0}', String(count));
        }
    }
    const clearBtn = modal.querySelector('[data-multiselect-clear]');
    if (clearBtn) {
        clearBtn.classList.toggle('hidden', count === 0);
    }
    const submitBtn = modal.querySelector('[data-multiselect-submit]');
    if (submitBtn) {
        submitBtn.disabled = count === 0;
        const label = count === 0
            ? (submitBtn.dataset.labelEmpty || 'Add')
            : (submitBtn.dataset.labelCount || 'Add ({0})').replace('{0}', String(count));
        submitBtn.textContent = label;
    }
}

function syncMultiselectCheckboxes(container, modal) {
    const selectedIds = getMultiselectSet(modal);
    container.querySelectorAll('input[type="checkbox"][data-multiselect-checkbox]').forEach(cb => {
        cb.checked = selectedIds.has(cb.value);
    });
}

function resetMultiselectSelection(modal) {
    const selectedIds = getMultiselectSet(modal);
    selectedIds.clear();
    modal.querySelectorAll('input[type="checkbox"][data-multiselect-checkbox]').forEach(cb => {
        cb.checked = false;
    });
    syncMultiselectUi(modal);
}

function resetMultiselectModal(modal) {
    resetMultiselectSelection(modal);
    const searchInput = modal.querySelector('[data-multiselect-search]');
    if (searchInput) {
        searchInput.value = '';
    }
}

function openWardenDialog(dialog) {
    if (!dialog.dataset.dialogCloseBound) {
        dialog.dataset.dialogCloseBound = 'true';
        dialog.addEventListener('close', function () {
            const modal = dialog.matches('[data-multiselect-modal]')
                ? dialog
                : dialog.querySelector('[data-multiselect-modal]');
            if (modal) {
                resetMultiselectModal(modal);
            }
            if (typeof window.wardenResetDialogOnClose === 'function') {
                window.wardenResetDialogOnClose(dialog);
            }
        });
    }
    const modal = dialog.matches('[data-multiselect-modal]')
        ? dialog
        : dialog.querySelector('[data-multiselect-modal]');
    if (modal) {
        resetMultiselectModal(modal);
    }
    if (!dialog.open) {
        dialog.showModal();
    }
    const searchInput = dialog.querySelector('[data-multiselect-search]');
    if (searchInput) {
        searchInput.focus();
        searchInput.dispatchEvent(new CustomEvent('warden:load', { bubbles: true }));
        return;
    }
    const varSearchInput = dialog.querySelector('[data-var-search-input]');
    if (varSearchInput) {
        varSearchInput.focus();
    }
}

document.addEventListener('DOMContentLoaded', function () {
    enforceMobileSidebarClosed();
    syncClientTypeFields(document.querySelector('[data-client-type-toggle]'));
    syncClientCreateConstraints(document.getElementById('create-client-form'));
    syncCommandShortcutLabels();
});

document.addEventListener('htmx:beforeSwap', function (e) {
    const target = e.detail && e.detail.target;
    if (e.detail && e.detail.boosted) {
        closeHeaderPopovers(document.body);
        document.querySelectorAll('dialog.dialog[open], dialog.alert-dialog[open], dialog.command-dialog[open]').forEach(dialog => {
            dialog.close();
        });
    }
    if (!target || typeof target.querySelectorAll !== 'function') return;
    target.querySelectorAll('dialog.dialog[open], dialog.alert-dialog[open], dialog.command-dialog[open]').forEach(dialog => {
        dialog.close();
    });
});

document.addEventListener('htmx:afterSwap', function (e) {
    enforceMobileSidebarClosed();
    syncClientTypeFields(document.querySelector('[data-client-type-toggle]'));
    syncClientCreateConstraints(document.getElementById('create-client-form'));
    syncCommandShortcutLabels();
    initLazyAdminModules();
    const target = e.detail && e.detail.target;
    if (target && target.id === 'warden-command-results') {
        const command = target.closest('.command');
        if (command && typeof command.refresh === 'function') {
            command.refresh();
        }
    }
    if (target && typeof target.closest === 'function') {
        const modal = target.closest('[data-multiselect-modal]');
        if (modal) {
            syncMultiselectCheckboxes(target, modal);
            syncMultiselectUi(modal);
        }
    }
});

document.addEventListener('change', function (e) {
    const multiselectCheckbox = e.target?.closest?.('input[type="checkbox"][data-multiselect-checkbox]');
    if (multiselectCheckbox) {
        const modal = multiselectCheckbox.closest('[data-multiselect-modal]');
        if (modal) {
            const selectedIds = getMultiselectSet(modal);
            if (multiselectCheckbox.checked) {
                selectedIds.add(multiselectCheckbox.value);
            } else {
                selectedIds.delete(multiselectCheckbox.value);
            }
            syncMultiselectUi(modal);
        }
        return;
    }
    const appTypeSelect = e.target?.closest?.('[data-application-type-preset]');
    if (appTypeSelect) {
        applyApplicationTypePreset(appTypeSelect);
        return;
    }
    const createFormRadio = e.target?.closest?.('#create-client-form input[type="radio"][name="firstParty"], #create-client-form input[type="radio"][name="authenticationMethod"]');
    if (createFormRadio) {
        syncClientCreateConstraints(createFormRadio.closest('form'));
        return;
    }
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
