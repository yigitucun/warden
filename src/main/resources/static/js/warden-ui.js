(() => {
    const SVG_NS = 'http://www.w3.org/2000/svg';
    const MUTATING_VERBS = new Set(['post', 'put', 'patch', 'delete']);
    const PROGRESS_DELAY_MS = 130;

    const activeLoadingButtons = new Set();
    const xhrLoadingButtons = new WeakMap();

    let activeBoostCount = 0;
    let progressDelayTimer = null;
    let progressResetTimer = null;
    let activeTableDropdown = null;

    function closeActiveTableDropdown(focusOnTrigger = false) {
        const root = activeTableDropdown;
        if (!root) return;
        activeTableDropdown = null;
        if (!root.isConnected) return;
        const popover = root.querySelector(':scope > [data-popover]');
        if (popover && popover.getAttribute('aria-hidden') === 'true') return;
        if (typeof root.close === 'function') {
            root.close(focusOnTrigger);
        } else {
            root.querySelector(':scope > button')?.setAttribute('aria-expanded', 'false');
            popover?.setAttribute('aria-hidden', 'true');
        }
    }

    function positionTableDropdown(root) {
        if (!root || !root.isConnected) return;
        const trigger = root.querySelector(':scope > button');
        const popover = root.querySelector(':scope > [data-popover]');
        if (!trigger || !popover || popover.getAttribute('aria-hidden') === 'true') return;

        popover.dataset.wardenFloating = 'true';

        const gap = 4;
        const margin = 8;
        const triggerRect = trigger.getBoundingClientRect();
        const popoverWidth = popover.offsetWidth;
        const popoverHeight = popover.offsetHeight;
        const align = popover.dataset.align || 'start';

        let left;
        if (align === 'end') {
            left = triggerRect.right - popoverWidth;
        } else if (align === 'center') {
            left = triggerRect.left + (triggerRect.width - popoverWidth) / 2;
        } else {
            left = triggerRect.left;
        }
        left = Math.max(margin, Math.min(left, window.innerWidth - popoverWidth - margin));

        const spaceBelow = window.innerHeight - triggerRect.bottom - gap - margin;
        const spaceAbove = triggerRect.top - gap - margin;
        const preferTop = popover.dataset.side === 'top' || (spaceBelow < popoverHeight && spaceAbove > spaceBelow);

        let top = preferTop
            ? triggerRect.top - popoverHeight - gap
            : triggerRect.bottom + gap;
        top = Math.max(margin, Math.min(top, window.innerHeight - popoverHeight - margin));

        popover.style.setProperty('--warden-popover-top', `${Math.round(top)}px`);
        popover.style.setProperty('--warden-popover-left', `${Math.round(left)}px`);
        activeTableDropdown = root;
    }

    function getUiText(key, fallback, param) {
        const el = document.getElementById('warden-ui-i18n');
        let text = (el && el.dataset && el.dataset[key]) ? el.dataset[key] : fallback;
        if (param !== undefined && param !== null) {
            text = text.replace('{0}', String(param));
        }
        return text;
    }

    function ensureToaster() {
        const toaster = document.getElementById('toaster');
        if (!toaster) return null;
        if (typeof toaster.toast !== 'function' && window.basecoat && typeof window.basecoat.initAll === 'function') {
            window.basecoat.initAll();
        }
        return typeof toaster.toast === 'function' ? toaster : null;
    }

    function wardenToast(config) {
        if (!config || !config.title) return null;
        const toaster = ensureToaster();
        if (!toaster) return null;
        const payload = {
            category: config.category || 'info',
            title: String(config.title),
            closeButton: true
        };
        if (config.description) {
            payload.description = String(config.description);
        }
        if (typeof config.duration === 'number') {
            payload.duration = config.duration;
        }
        return toaster.toast(payload);
    }

    function drainFlashToasts() {
        const nodes = document.querySelectorAll('[data-warden-toast]');
        if (!nodes.length) return;
        nodes.forEach((node) => {
            const title = node.dataset.title;
            const category = node.dataset.category || 'info';
            const description = node.dataset.description || '';
            node.remove();
            if (title) {
                wardenToast({ category, title, description });
            }
        });
        document.querySelectorAll('[data-warden-flash-toasts]').forEach((wrap) => {
            if (!wrap.querySelector('[data-warden-toast]')) {
                wrap.remove();
            }
        });
    }

    function createSpinnerSvg(dataIcon) {
        const svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('xmlns', SVG_NS);
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('role', 'status');
        svg.setAttribute('aria-label', getUiText('loading', 'Loading'));
        svg.setAttribute('class', 'size-4 shrink-0 motion-safe:animate-spin lucide lucide-loader-circle');
        svg.dataset.wardenSpinner = 'true';
        if (dataIcon) {
            svg.setAttribute('data-icon', dataIcon);
        }
        const path = document.createElementNS(SVG_NS, 'path');
        path.setAttribute('d', 'M21 12a9 9 0 1 1-6.219-8.56');
        svg.appendChild(path);
        return svg;
    }

    function startButtonLoading(btn, options) {
        if (!btn || btn.tagName !== 'BUTTON') return;
        if (btn.hasAttribute('data-no-spinner') || btn.dataset.wardenLoading === 'true') return;

        const rect = btn.getBoundingClientRect();
        if (rect.width > 0) {
            btn.dataset.wardenOrigMinWidth = btn.style.minWidth || '';
            btn.style.minWidth = `${Math.ceil(rect.width)}px`;
        }

        const existingSvg = Array.from(btn.querySelectorAll('svg')).find(
            (svg) => !svg.dataset.wardenSpinner
        );
        if (existingSvg) {
            const iconPos = existingSvg.getAttribute('data-icon');
            const spinner = createSpinnerSvg(iconPos);
            existingSvg.dataset.wardenHiddenIcon = 'true';
            existingSvg.parentNode.insertBefore(spinner, existingSvg);
        } else {
            const hasText = (btn.textContent || '').trim().length > 0;
            const spinner = createSpinnerSvg(hasText ? 'inline-start' : null);
            btn.insertBefore(spinner, btn.firstChild);
        }

        btn.dataset.wardenLoading = 'true';
        btn.setAttribute('aria-busy', 'true');
        activeLoadingButtons.add(btn);

        if (options && options.deferDisable) {
            clearTimeout(btn._wardenDisableTimer);
            btn._wardenDisableTimer = setTimeout(() => {
                if (btn.dataset.wardenLoading === 'true') {
                    btn.disabled = true;
                }
            }, 0);
        } else {
            btn.disabled = true;
        }
    }

    function stopButtonLoading(btn) {
        if (!btn) return;
        clearTimeout(btn._wardenDisableTimer);
        btn._wardenDisableTimer = null;

        btn.querySelectorAll('[data-warden-spinner="true"]').forEach((spinner) => spinner.remove());
        btn.querySelectorAll('[data-warden-hidden-icon="true"]').forEach((icon) => {
            delete icon.dataset.wardenHiddenIcon;
        });

        if (btn.dataset.wardenOrigMinWidth !== undefined) {
            btn.style.minWidth = btn.dataset.wardenOrigMinWidth;
            delete btn.dataset.wardenOrigMinWidth;
        }

        delete btn.dataset.wardenLoading;
        btn.removeAttribute('aria-busy');
        btn.disabled = false;

        const form = btn.closest('form');
        if (form && form.dataset.submitting === 'true') {
            delete form.dataset.submitting;
        }
        activeLoadingButtons.delete(btn);
    }

    function resetAllLoadingButtons() {
        Array.from(activeLoadingButtons).forEach((btn) => stopButtonLoading(btn));
        document.querySelectorAll('form[data-submitting="true"]').forEach((form) => {
            delete form.dataset.submitting;
        });
        resetProgressBar();
    }

    function isBoostedElement(el) {
        if (!el || typeof el.closest !== 'function') return false;
        const boostHost = el.closest('[hx-boost]');
        return Boolean(boostHost && boostHost.getAttribute('hx-boost') === 'true');
    }

    function isHtmxManagedForm(form) {
        if (!form) return false;
        if (
            form.hasAttribute('hx-post') ||
            form.hasAttribute('hx-put') ||
            form.hasAttribute('hx-patch') ||
            form.hasAttribute('hx-delete') ||
            form.hasAttribute('hx-get')
        ) {
            return true;
        }
        return isBoostedElement(form);
    }

    function resolveFormSubmitButton(form, submitter) {
        if (submitter && submitter.tagName === 'BUTTON') {
            return submitter;
        }
        if (!form) return null;
        return form.querySelector('button[type="submit"], button:not([type])');
    }

    function startProgressBar() {
        const bar = document.getElementById('warden-progress');
        if (!bar) return;
        activeBoostCount += 1;
        if (activeBoostCount > 1) return;

        clearTimeout(progressResetTimer);
        clearTimeout(progressDelayTimer);
        progressDelayTimer = setTimeout(() => {
            if (activeBoostCount <= 0) return;
            bar.dataset.state = 'active';
            requestAnimationFrame(() => {
                if (activeBoostCount > 0 && bar.dataset.state === 'active') {
                    bar.dataset.state = 'trickle';
                }
            });
        }, PROGRESS_DELAY_MS);
    }

    function finishProgressBar() {
        activeBoostCount = Math.max(0, activeBoostCount - 1);
        if (activeBoostCount > 0) return;

        clearTimeout(progressDelayTimer);
        progressDelayTimer = null;

        const bar = document.getElementById('warden-progress');
        if (!bar) return;
        if (bar.dataset.state === 'active' || bar.dataset.state === 'trickle') {
            bar.dataset.state = 'done';
            clearTimeout(progressResetTimer);
            progressResetTimer = setTimeout(() => {
                if (activeBoostCount === 0) {
                    delete bar.dataset.state;
                }
            }, 340);
        }
    }

    function resetProgressBar() {
        activeBoostCount = 0;
        clearTimeout(progressDelayTimer);
        clearTimeout(progressResetTimer);
        progressDelayTimer = null;
        progressResetTimer = null;
        const bar = document.getElementById('warden-progress');
        if (bar) {
            delete bar.dataset.state;
        }
    }

    function wardenCopy(btn) {
        const value = btn?.dataset?.copyValue;
        if (!value || !navigator.clipboard) return;
        navigator.clipboard.writeText(value).then(() => {
            const live = document.getElementById('warden-live-region');
            const copiedLabel = btn.dataset.copiedLabel || getUiText('copied', 'Copied');
            const origTitle = btn.dataset.origTitle ?? btn.getAttribute('title') ?? '';
            btn.dataset.origTitle = origTitle;
            btn.setAttribute('title', copiedLabel);
            btn.dataset.copied = 'true';
            if (live) live.textContent = copiedLabel;
            wardenToast({ category: 'success', title: copiedLabel, duration: 2500 });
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

    function syncTurnstileWidgets(resetWidgets) {
        const widgets = document.querySelectorAll('[data-warden-turnstile="true"]');
        if (!widgets.length) return;
        const theme = document.documentElement.classList.contains('dark') ? 'dark' : 'light';
        widgets.forEach((widget) => {
            widget.setAttribute('data-theme', theme);
            if (resetWidgets && window.turnstile && typeof window.turnstile.reset === 'function') {
                try {
                    window.turnstile.reset(widget);
                } catch (_) {
                    // Widget may not be initialized yet
                }
            }
        });
    }

    function syncAttackProtectionControls() {
        document.querySelectorAll('[data-radio-card-group]').forEach((group) => {
            group.querySelectorAll('[data-radio-card]').forEach((card) => {
                const radio = card.querySelector('input[type="radio"]');
                if (radio) {
                    card.dataset.checked = radio.checked ? 'true' : 'false';
                }
            });
        });

        document.querySelectorAll('[data-reveal-for-radio]').forEach((section) => {
            const radioName = section.dataset.revealForRadio;
            const targetValue = section.dataset.revealValue;
            if (!radioName || targetValue === undefined) return;
            const checked = document.querySelector(`input[type="radio"][name="${CSS.escape(radioName)}"]:checked`);
            const visible = Boolean(checked && checked.value === targetValue);
            setSectionVisibility(section, visible);
        });

        document.querySelectorAll('[data-reveal-any-radio]').forEach((section) => {
            const names = (section.dataset.revealAnyRadio || '')
                .split(',')
                .map((n) => n.trim())
                .filter(Boolean);
            const targetValue = section.dataset.revealValue;
            if (!names.length || targetValue === undefined) return;
            const visible = names.some((name) => {
                const checked = document.querySelector(`input[type="radio"][name="${CSS.escape(name)}"]:checked`);
                return Boolean(checked && checked.value === targetValue);
            });
            setSectionVisibility(section, visible);
        });

        document.querySelectorAll('[data-master-toggle]').forEach((toggle) => {
            syncMasterTogglePill(toggle);
        });
    }

    function setSectionVisibility(section, visible) {
        section.classList.toggle('hidden', !visible);
        if (section.dataset.disableWhenHidden === 'true') {
            section.querySelectorAll('input, select, textarea').forEach((field) => {
                field.disabled = !visible;
            });
        }
    }

    function syncMasterTogglePill(toggle) {
        const pillKey = toggle.dataset.masterToggle;
        if (!pillKey) return;
        const pill = document.querySelector(`[data-status-pill="${CSS.escape(pillKey)}"]`);
        if (!pill) return;
        const enabled = Boolean(toggle.checked);
        const dot = pill.querySelector('[data-status-dot]');
        const label = pill.querySelector('[data-status-label]');
        if (dot) {
            dot.classList.toggle('bg-emerald-500', enabled);
            dot.classList.toggle('bg-muted-foreground/40', !enabled);
        }
        if (label) {
            label.textContent = enabled
                ? (pill.dataset.enabledLabel || 'Enabled')
                : (pill.dataset.disabledLabel || 'Disabled');
        }
    }

    window.wardenCopy = wardenCopy;
    window.wardenOpenConfirmDialog = wardenOpenConfirmDialog;
    window.wardenEnsureScript = wardenEnsureScript;
    window.wardenToast = wardenToast;

    document.addEventListener('DOMContentLoaded', () => {
        drainFlashToasts();
        syncTurnstileWidgets(false);
        syncAttackProtectionControls();
    });

    document.addEventListener('basecoat:theme', () => {
        syncTurnstileWidgets(false);
    });

    window.addEventListener('pageshow', () => {
        resetAllLoadingButtons();
        syncTurnstileWidgets(true);
    });

    document.addEventListener('basecoat:popover', (e) => {
        const source = e.detail?.source;
        if (source && source.classList?.contains('dropdown-menu') && source.closest('.table-container')) {
            queueMicrotask(() => positionTableDropdown(source));
        } else {
            activeTableDropdown = null;
        }
    });

    window.addEventListener('resize', () => {
        closeActiveTableDropdown(false);
    }, { passive: true });

    window.addEventListener('scroll', (e) => {
        if (!activeTableDropdown) return;
        if (e.target instanceof Node && activeTableDropdown.contains(e.target)) return;
        closeActiveTableDropdown(false);
    }, { capture: true, passive: true });

    document.addEventListener('htmx:beforeSwap', () => {
        closeActiveTableDropdown(false);
    });

    document.addEventListener('htmx:historyRestore', () => {
        closeActiveTableDropdown(false);
        resetAllLoadingButtons();
    });

    document.addEventListener('warden:toast', (e) => {
        const detail = e.detail;
        if (!detail) return;
        const title = detail.title || detail.message || (typeof detail.value === 'string' ? detail.value : '');
        if (!title) return;
        wardenToast({
            category: detail.category || 'info',
            title,
            description: detail.description || '',
            duration: typeof detail.duration === 'number' ? detail.duration : undefined
        });
    });

    document.addEventListener('submit', (e) => {
        const form = e.target;
        if (!form || form.tagName !== 'FORM') return;
        if (e.defaultPrevented) return;
        if (isHtmxManagedForm(form)) return;

        const method = (form.getAttribute('method') || 'get').toLowerCase();
        if (!MUTATING_VERBS.has(method)) return;

        if (form.dataset.submitting === 'true') {
            e.preventDefault();
            return;
        }
        if (typeof form.checkValidity === 'function' && !form.checkValidity()) {
            return;
        }

        form.dataset.submitting = 'true';
        const submitter = resolveFormSubmitButton(form, e.submitter);
        if (submitter) {
            startButtonLoading(submitter, { deferDisable: true });
        }
    });

    document.addEventListener('htmx:beforeRequest', (e) => {
        if (e.defaultPrevented) return;
        const detail = e.detail || {};
        if (detail.boosted) {
            startProgressBar();
        }
        const verb = (detail.requestConfig?.verb || '').toLowerCase();
        if (!MUTATING_VERBS.has(verb)) return;

        const elt = detail.elt;
        let btn = null;
        if (elt && elt.tagName === 'BUTTON') {
            btn = elt;
        } else if (elt && elt.tagName === 'FORM') {
            btn = resolveFormSubmitButton(elt, detail.requestConfig?.triggeringEvent?.submitter);
        } else if (elt && typeof elt.closest === 'function') {
            btn = elt.closest('button');
        }
        if (btn && detail.xhr) {
            startButtonLoading(btn, { deferDisable: false });
            xhrLoadingButtons.set(detail.xhr, btn);
        }
    });

    function handleHtmxComplete(e) {
        const detail = e.detail || {};
        if (detail.boosted) {
            finishProgressBar();
        }
        if (detail.xhr) {
            const btn = xhrLoadingButtons.get(detail.xhr);
            if (btn) {
                xhrLoadingButtons.delete(detail.xhr);
                stopButtonLoading(btn);
            }
        }
    }

    document.addEventListener('htmx:afterRequest', handleHtmxComplete);
    document.addEventListener('htmx:sendAbort', handleHtmxComplete);

    document.addEventListener('htmx:responseError', (e) => {
        handleHtmxComplete(e);
        const xhr = e.detail?.xhr;
        const status = xhr ? xhr.status : 0;
        if (status === 400 || status === 409 || status === 422) {
            const contentType = (xhr.getResponseHeader('Content-Type') || '').toLowerCase();
            if (contentType.includes('text/html')) {
                return;
            }
        }
        const retryAfterRaw = xhr ? xhr.getResponseHeader('Retry-After') : null;
        const retryAfter = retryAfterRaw && /^\d+$/.test(retryAfterRaw.trim()) ? retryAfterRaw.trim() : null;

        let message;
        if (status === 429) {
            message = retryAfter
                ? getUiText('rateLimitedRetry', 'Too many requests. Try again in {0}s.', retryAfter)
                : getUiText('rateLimited', 'Too many requests. Please wait a moment and try again.');
        } else if (status === 503) {
            message = retryAfter
                ? getUiText('overloadedRetry', 'Service is temporarily busy. Try again in {0}s.', retryAfter)
                : getUiText('overloaded', 'Service is temporarily busy. Please try again shortly.');
        } else {
            message = getUiText('error', 'Something went wrong. Please try again.');
        }
        wardenToast({ category: 'error', title: message, duration: 5000 });
    });

    document.addEventListener('htmx:sendError', (e) => {
        handleHtmxComplete(e);
        wardenToast({
            category: 'error',
            title: getUiText('networkError', 'Network error. Check your connection and try again.'),
            duration: 5000
        });
    });

    document.addEventListener('htmx:timeout', (e) => {
        handleHtmxComplete(e);
        wardenToast({
            category: 'error',
            title: getUiText('networkError', 'Network error. Check your connection and try again.'),
            duration: 5000
        });
    });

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
        const masterToggle = e.target?.closest?.('[data-master-toggle]');
        if (masterToggle) {
            syncMasterTogglePill(masterToggle);
        }
        const radioInput = e.target?.closest?.('input[type="radio"]');
        if (radioInput && (radioInput.closest('[data-radio-card-group]') || document.querySelector('[data-reveal-for-radio], [data-reveal-any-radio]'))) {
            syncAttackProtectionControls();
        }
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
        drainFlashToasts();
        syncTurnstileWidgets(true);
        syncAttackProtectionControls();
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
})();
