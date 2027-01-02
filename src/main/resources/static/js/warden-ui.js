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
    let activeScPopover = null;

    function closeActiveScPopover(focusTrigger = false) {
        const root = activeScPopover;
        if (!root) return;
        activeScPopover = null;
        if (!root.isConnected) return;
        const trigger = root.querySelector('[data-sc-popover-trigger]');
        const panel = root.querySelector('[data-sc-popover-panel]');
        if (panel) panel.hidden = true;
        if (trigger) {
            trigger.setAttribute('aria-expanded', 'false');
            if (focusTrigger) trigger.focus();
        }
    }

    function positionScPopover(root) {
        const trigger = root.querySelector('[data-sc-popover-trigger]');
        const panel = root.querySelector('[data-sc-popover-panel]');
        if (!trigger || !panel || panel.hidden) return;
        const gap = 6;
        const margin = 8;
        const triggerRect = trigger.getBoundingClientRect();
        const panelWidth = panel.offsetWidth;
        const panelHeight = panel.offsetHeight;
        const align = panel.dataset.align || 'start';

        let left = align === 'end'
            ? triggerRect.right - panelWidth
            : triggerRect.left;
        left = Math.max(margin, Math.min(left, window.innerWidth - panelWidth - margin));

        const spaceBelow = window.innerHeight - triggerRect.bottom - gap - margin;
        const spaceAbove = triggerRect.top - gap - margin;
        const preferTop = spaceBelow < panelHeight && spaceAbove > spaceBelow;
        let top = preferTop
            ? triggerRect.top - panelHeight - gap
            : triggerRect.bottom + gap;
        top = Math.max(margin, Math.min(top, window.innerHeight - panelHeight - margin));

        panel.style.setProperty('--warden-popover-top', `${Math.round(top)}px`);
        panel.style.setProperty('--warden-popover-left', `${Math.round(left)}px`);
        activeScPopover = root;
    }

    function updateScMultiselectSummary(root) {
        if (!root) return;
        const checkboxes = Array.from(root.querySelectorAll('input[type="checkbox"][data-sc-option-checkbox]'));
        const total = checkboxes.length;
        const selected = checkboxes.filter((cb) => cb.checked).length;
        const summary = root.querySelector('[data-sc-multiselect-summary]');
        if (summary) {
            const tpl = summary.dataset.summaryTemplate || '{0} of {1} selected';
            summary.textContent = tpl.replace('{0}', String(selected)).replace('{1}', String(total));
        }
        const badge = root.querySelector('[data-sc-multiselect-badge]');
        if (badge) {
            badge.textContent = String(selected);
            badge.classList.toggle('hidden', selected === 0);
        }
    }

    function filterScMultiselectOptions(input) {
        const root = input.closest('[data-sc-popover-root]');
        if (!root) return;
        const needle = (input.value || '').trim().toLowerCase();
        const items = root.querySelectorAll('[data-sc-option-item]');
        let visibleCount = 0;
        items.forEach((item) => {
            const hay = (item.dataset.scSearch || '').toLowerCase();
            const match = !needle || hay.includes(needle);
            item.classList.toggle('hidden', !match);
            if (match) visibleCount += 1;
        });
        const emptyEl = root.querySelector('[data-sc-option-empty]');
        if (emptyEl) {
            emptyEl.classList.toggle('hidden', visibleCount > 0);
        }
    }

    function hideChartTooltip(chartRoot) {
        if (!chartRoot) return;
        const tooltip = chartRoot.querySelector('[data-chart-tooltip]');
        if (tooltip) tooltip.hidden = true;
        const crosshair = chartRoot.querySelector('[data-chart-crosshair]');
        if (crosshair) crosshair.setAttribute('visibility', 'hidden');
        const dots = chartRoot.querySelector('[data-chart-dots]');
        if (dots) dots.replaceChildren();
    }

    function showChartTooltip(band) {
        const chartRoot = band.closest('[data-warden-chart]');
        if (!chartRoot) return;
        const svg = chartRoot.querySelector('svg');
        const tooltip = chartRoot.querySelector('[data-chart-tooltip]');
        const crosshair = chartRoot.querySelector('[data-chart-crosshair]');
        const dots = chartRoot.querySelector('[data-chart-dots]');
        if (!svg || !tooltip) return;

        const cx = band.dataset.chartCx || '0';
        if (crosshair) {
            crosshair.setAttribute('x1', cx);
            crosshair.setAttribute('x2', cx);
            crosshair.setAttribute('visibility', 'visible');
        }

        let items = [];
        try {
            items = JSON.parse(band.dataset.tooltipItems || '[]');
        } catch (_) {
            items = [];
        }

        if (dots) {
            dots.replaceChildren();
            items.forEach((item) => {
                const circle = document.createElementNS(SVG_NS, 'circle');
                circle.setAttribute('cx', cx);
                circle.setAttribute('cy', String(item.y));
                circle.setAttribute('r', '3.5');
                circle.setAttribute('fill', item.color || 'currentColor');
                circle.setAttribute('stroke', 'var(--card)');
                circle.setAttribute('stroke-width', '1.5');
                dots.appendChild(circle);
            });
        }

        tooltip.replaceChildren();
        const heading = document.createElement('div');
        heading.className = 'font-medium text-foreground mb-1 tabular-nums';
        heading.textContent = band.dataset.tooltipLabel || '';
        tooltip.appendChild(heading);

        const list = document.createElement('div');
        list.className = 'space-y-0.5';
        items.forEach((item) => {
            const row = document.createElement('div');
            row.className = 'flex items-center justify-between gap-4';

            const left = document.createElement('span');
            left.className = 'flex items-center gap-1.5 text-muted-foreground min-w-0';
            const dot = document.createElement('span');
            dot.className = 'warden-sc-dot';
            dot.style.setProperty('--dot-color', item.color || 'var(--primary)');
            const label = document.createElement('span');
            label.className = 'truncate';
            label.textContent = String(item.label || '');
            left.appendChild(dot);
            left.appendChild(label);

            const val = document.createElement('span');
            val.className = 'font-medium text-foreground tabular-nums';
            val.textContent = String(item.value ?? 0);

            row.appendChild(left);
            row.appendChild(val);
            list.appendChild(row);
        });
        tooltip.appendChild(list);
        tooltip.hidden = false;

        const rootRect = chartRoot.getBoundingClientRect();
        const bandRect = band.getBoundingClientRect();
        const tipWidth = tooltip.offsetWidth;
        const tipHeight = tooltip.offsetHeight;
        let leftPos = (bandRect.left - rootRect.left) + (bandRect.width / 2) + 12;
        if (leftPos + tipWidth > rootRect.width - 4) {
            leftPos = (bandRect.left - rootRect.left) + (bandRect.width / 2) - tipWidth - 12;
        }
        leftPos = Math.max(4, Math.min(leftPos, rootRect.width - tipWidth - 4));
        const topPos = Math.max(4, Math.min(18, rootRect.height - tipHeight - 4));
        tooltip.style.left = `${Math.round(leftPos)}px`;
        tooltip.style.top = `${Math.round(topPos)}px`;
    }

    function filterApiScopes(searchInput) {
        const group = searchInput.closest('[data-api-scope-group]');
        if (!group) return;
        const needle = (searchInput.value || '').trim().toLowerCase();
        let visibleCount = 0;
        group.querySelectorAll('[data-api-scope-item]').forEach((item) => {
            const hay = (item.dataset.scopeSearch || '').toLowerCase();
            const match = !needle || hay.includes(needle);
            item.classList.toggle('hidden', !match);
            if (match) visibleCount += 1;
        });
        const emptyEl = group.querySelector('[data-api-scope-empty]');
        if (emptyEl) {
            emptyEl.classList.toggle('hidden', visibleCount > 0);
        }
    }

    function syncApiChannelPanel(toggle) {
        const key = toggle?.dataset?.apiChannelToggle;
        if (!key) return;
        const panel = document.querySelector(`[data-api-channel-panel="${CSS.escape(key)}"]`);
        if (panel) {
            panel.classList.toggle('opacity-50', !toggle.checked);
        }
    }

    function resetDialogOnClose(dialog) {
        if (!dialog) return;
        if (dialog.dataset.resetOnClose === 'true') {
            dialog.querySelectorAll('[data-dialog-error]').forEach((el) => el.remove());
            const form = dialog.querySelector('form');
            if (form) {
                if (dialog.dataset.resetFormOnClose === 'true') {
                    form.reset();
                    if (form.dataset.createClientModalForm === 'true') {
                        const nameInput = form.querySelector('#modal-client-name');
                        if (nameInput) nameInput.value = '';
                        const thirdPartyInput = form.querySelector('#modal-third-party');
                        if (thirdPartyInput) thirdPartyInput.checked = false;
                        form.querySelectorAll('input[type="radio"][name="applicationType"]').forEach((radio) => {
                            radio.checked = radio.value === 'REGULAR_WEB';
                        });
                    }
                    form.querySelectorAll('[data-api-channel-toggle]').forEach((toggle) => {
                        syncApiChannelPanel(toggle);
                    });
                    form.querySelectorAll('[data-api-scope-search]').forEach((input) => {
                        input.value = '';
                        filterApiScopes(input);
                    });
                } else {
                    form.querySelectorAll('input[type="text"], input[type="email"], input[type="search"], textarea').forEach((field) => {
                        field.value = '';
                    });
                    form.querySelectorAll('select[data-default-value]').forEach((select) => {
                        select.value = select.dataset.defaultValue || '';
                    });
                }
                syncAttackProtectionControls();
            }
        }
        if (dialog.id === 'email-variables-dialog') {
            const searchInput = dialog.querySelector('[data-var-search-input]');
            if (searchInput) {
                searchInput.value = '';
                filterEmailVariables(searchInput);
            }
        }
    }

    function openAutoDialogs() {
        document.querySelectorAll('dialog[data-auto-open-dialog="true"]').forEach((dialog) => {
            dialog.removeAttribute('data-auto-open-dialog');
            if (!dialog.dataset.dialogCloseBound) {
                dialog.dataset.dialogCloseBound = 'true';
                dialog.addEventListener('close', () => {
                    resetDialogOnClose(dialog);
                });
            }
            if (!dialog.open && typeof dialog.showModal === 'function') {
                dialog.showModal();
            }
        });
    }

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

        const form = btn.form || btn.closest('form');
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
        return form.querySelector('button[type="submit"], button:not([type])')
            || (form.id ? document.querySelector(`button[type="submit"][form="${CSS.escape(form.id)}"]`) : null);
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

    function copyTextToClipboard(value) {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            return navigator.clipboard.writeText(value).catch(() => fallbackExecCopy(value));
        }
        return fallbackExecCopy(value);
    }

    function fallbackExecCopy(value) {
        return new Promise((resolve, reject) => {
            const textarea = document.createElement('textarea');
            textarea.value = value;
            textarea.setAttribute('readonly', '');
            textarea.style.position = 'fixed';
            textarea.style.top = '-9999px';
            textarea.style.left = '-9999px';
            document.body.appendChild(textarea);
            try {
                textarea.select();
                const ok = document.execCommand('copy');
                if (ok) {
                    resolve();
                } else {
                    reject(new Error('execCommand copy failed'));
                }
            } catch (err) {
                reject(err);
            } finally {
                textarea.remove();
            }
        });
    }

    function wardenCopy(btn) {
        const value = btn?.dataset?.copyValue;
        if (!value) return;
        copyTextToClipboard(value).then(() => {
            const live = document.getElementById('warden-live-region');
            const copiedLabel = btn.dataset.copiedLabel || getUiText('copied', 'Copied');
            const origTitle = btn.dataset.origTitle ?? btn.getAttribute('title') ?? '';
            btn.dataset.origTitle = origTitle;
            btn.setAttribute('title', copiedLabel);
            btn.dataset.copied = 'true';
            const labelSpan = btn.querySelector('span');
            if (labelSpan) {
                if (btn.dataset.origLabel === undefined) {
                    btn.dataset.origLabel = labelSpan.textContent || '';
                }
                labelSpan.textContent = copiedLabel;
            }
            if (live) live.textContent = copiedLabel;
            wardenToast({ category: 'success', title: copiedLabel, duration: 2500 });
            clearTimeout(btn._copyTimer);
            btn._copyTimer = setTimeout(() => {
                btn.setAttribute('title', btn.dataset.origTitle || '');
                if (labelSpan && btn.dataset.origLabel !== undefined) {
                    labelSpan.textContent = btn.dataset.origLabel;
                }
                delete btn.dataset.copied;
            }, 1500);
        }).catch(() => {
            // Silently ignore if clipboard access is denied by the browser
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

        confirmBtn?.addEventListener('click', handleConfirm);
        cancelBtn?.addEventListener('click', handleCancel);
        dialog.addEventListener('cancel', handleCancel);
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

    function resolveCaptchaThemeForWidget(widget) {
        const authPage = widget.closest('.wb-auth-page');
        const configured = authPage ? (authPage.dataset.captchaTheme || 'auto').toLowerCase() : 'auto';
        if (configured === 'light' || configured === 'dark') {
            return configured;
        }
        return document.documentElement.classList.contains('dark') ? 'dark' : 'light';
    }

    function syncTurnstileWidgets(resetWidgets) {
        const widgets = document.querySelectorAll('[data-warden-captcha], [data-warden-turnstile="true"]');
        if (!widgets.length) return;
        widgets.forEach((widget) => {
            const theme = resolveCaptchaThemeForWidget(widget);
            widget.setAttribute('data-theme', theme);
            const isTurnstile = widget.dataset.wardenTurnstile === 'true'
                || widget.dataset.wardenCaptcha === 'turnstile';
            if (isTurnstile && resetWidgets && window.turnstile && typeof window.turnstile.reset === 'function') {
                try {
                    window.turnstile.reset(widget);
                } catch (_) {
                    // Widget may not be initialized yet
                }
            }
        });
    }

    function syncAttackProtectionControls() {
        document.querySelectorAll('[data-reveal-any-radio]').forEach((section) => {
            const names = (section.dataset.revealAnyRadio || '')
                .split(',')
                .map((n) => n.trim())
                .filter(Boolean);
            const rawTarget = section.dataset.revealValue;
            if (!names.length || rawTarget === undefined) return;
            const targetValues = rawTarget.split(',').map((v) => v.trim()).filter(Boolean);
            const visible = names.some((name) => {
                const checked = document.querySelector(`input[type="radio"][name="${CSS.escape(name)}"]:checked`);
                return Boolean(checked && targetValues.includes(checked.value));
            });
            setSectionVisibility(section, visible);
        });

        document.querySelectorAll('[data-reveal-for-radio]').forEach((section) => {
            const radioName = section.dataset.revealForRadio;
            const targetValue = section.dataset.revealValue;
            if (!radioName || targetValue === undefined) return;
            const checked = document.querySelector(`input[type="radio"][name="${CSS.escape(radioName)}"]:checked`);
            const visible = Boolean(checked && checked.value === targetValue);
            setSectionVisibility(section, visible);
        });

        document.querySelectorAll('[data-reveal-for-select]').forEach((section) => {
            const selectName = section.dataset.revealForSelect;
            const targetValue = section.dataset.revealValue;
            if (!selectName || targetValue === undefined) return;
            const scope = section.closest('form') || document;
            const select = scope.querySelector(`select[name="${CSS.escape(selectName)}"]`);
            const visible = Boolean(select && select.value === targetValue);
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
        pill.setAttribute('data-variant', 'status');
        pill.dataset.status = enabled ? 'success' : 'neutral';
        const label = pill.querySelector('[data-status-label]');
        if (label) {
            label.textContent = enabled
                ? (pill.dataset.enabledLabel || 'Enabled')
                : (pill.dataset.disabledLabel || 'Disabled');
        }
    }

    function updateLineNumberGutter(textarea) {
        if (!textarea) return;
        const gutterId = textarea.dataset.lineNumberedEditor;
        if (!gutterId) return;
        const gutter = document.querySelector(`[data-editor-gutter="${CSS.escape(gutterId)}"]`);
        if (!gutter) return;
        const lines = (textarea.value || '').split('\n').length;
        const nums = new Array(Math.max(1, lines));
        for (let i = 0; i < nums.length; i += 1) {
            nums[i] = String(i + 1);
        }
        gutter.textContent = nums.join('\n');
        gutter.scrollTop = textarea.scrollTop;
    }

    function initLineNumberedEditors() {
        document.querySelectorAll('textarea[data-line-numbered-editor]').forEach((textarea) => {
            updateLineNumberGutter(textarea);
            if (textarea.dataset.gutterScrollBound === 'true') return;
            textarea.dataset.gutterScrollBound = 'true';
            textarea.addEventListener('scroll', () => {
                const gutterId = textarea.dataset.lineNumberedEditor;
                const gutter = gutterId ? document.querySelector(`[data-editor-gutter="${CSS.escape(gutterId)}"]`) : null;
                if (gutter) {
                    gutter.scrollTop = textarea.scrollTop;
                }
            }, { passive: true });
        });
    }

    function formatDurationSeconds(seconds) {
        if (!Number.isFinite(seconds) || seconds <= 0) return '';
        if (seconds % 86400 === 0) {
            const days = seconds / 86400;
            return `${seconds}s = ${days}d`;
        }
        if (seconds % 3600 === 0) {
            const hours = seconds / 3600;
            return `${seconds}s = ${hours}h`;
        }
        if (seconds >= 60) {
            const mins = Math.round(seconds / 60);
            return `${seconds}s ≈ ${mins}m`;
        }
        return `${seconds}s`;
    }

    function updateDurationHint(input) {
        if (!input) return;
        const targetId = input.dataset.durationSecondsInput;
        if (!targetId) return;
        const el = document.getElementById(targetId);
        if (!el) return;
        if (!el.dataset.origText) {
            el.dataset.origText = el.textContent || '';
        }
        const raw = Number.parseInt(input.value, 10);
        const formatted = formatDurationSeconds(raw);
        el.textContent = formatted ? `${formatted} · ${el.dataset.origText}` : el.dataset.origText;
    }

    function initDurationHints() {
        document.querySelectorAll('input[data-duration-seconds-input]').forEach((input) => {
            updateDurationHint(input);
        });
    }

    function filterEmailVariables(searchInput) {
        const listId = searchInput.dataset.varSearchInput;
        const container = listId ? document.getElementById(listId) : null;
        if (!container) return;
        const needle = (searchInput.value || '').trim().toLowerCase();
        let totalVisible = 0;
        container.querySelectorAll('[data-var-group]').forEach((group) => {
            let groupVisible = 0;
            group.querySelectorAll('[data-var-item]').forEach((item) => {
                const hay = (item.dataset.varSearch || '').toLowerCase();
                const match = !needle || hay.includes(needle);
                item.classList.toggle('hidden', !match);
                if (match) {
                    groupVisible += 1;
                    totalVisible += 1;
                }
            });
            group.classList.toggle('hidden', groupVisible === 0);
        });
        const emptyEl = container.querySelector('[data-var-empty]');
        if (emptyEl) {
            emptyEl.classList.toggle('hidden', totalVisible > 0);
        }
    }

    function syncEmailStatusBadge(toggle) {
        const pillKey = toggle.dataset.emailStatusToggle;
        if (!pillKey) return;
        const badge = document.querySelector(`[data-status-pill="${CSS.escape(pillKey)}"]`);
        if (!badge) return;
        const enabled = Boolean(toggle.checked);
        badge.setAttribute('data-variant', 'status');
        badge.dataset.status = enabled ? 'success' : 'neutral';
        const label = badge.querySelector('[data-status-label]');
        if (label) {
            label.textContent = enabled
                ? (badge.dataset.enabledLabel || 'Enabled')
                : (badge.dataset.disabledLabel || 'Disabled');
        }
    }

    function hydrateEmailPreviews() {
        document.querySelectorAll('[data-email-preview-root]').forEach((root) => {
            const source = root.querySelector('textarea[data-email-preview-source]');
            const frame = root.querySelector('iframe[data-email-preview-frame]');
            if (!source || !frame) return;
            const html = source.value || '';
            if (frame.getAttribute('srcdoc') !== html) {
                frame.srcdoc = html;
            }
        });
    }

    window.wardenCopy = wardenCopy;
    window.wardenOpenConfirmDialog = wardenOpenConfirmDialog;
    window.wardenEnsureScript = wardenEnsureScript;
    window.wardenToast = wardenToast;
    window.wardenResetDialogOnClose = resetDialogOnClose;

    const SIDEBAR_GROUPS_STORAGE_KEY = 'warden.admin.sidebar.collapsedGroups';
    const SIDEBAR_EXPANDED_GROUPS_STORAGE_KEY = 'warden.admin.sidebar.expandedGroups';

    function readSidebarGroupSet(storageKey) {
        try {
            const raw = window.localStorage.getItem(storageKey);
            if (!raw) return new Set();
            const parsed = JSON.parse(raw);
            return Array.isArray(parsed) ? new Set(parsed.filter((v) => typeof v === 'string')) : new Set();
        } catch (_) {
            return new Set();
        }
    }

    function writeSidebarGroupSet(storageKey, groupSet) {
        try {
            window.localStorage.setItem(storageKey, JSON.stringify(Array.from(groupSet)));
        } catch (_) {
            // Ignore storage quota or privacy-mode errors
        }
    }

    function readCollapsedSidebarGroups() {
        return readSidebarGroupSet(SIDEBAR_GROUPS_STORAGE_KEY);
    }

    function writeCollapsedSidebarGroups(collapsedSet) {
        writeSidebarGroupSet(SIDEBAR_GROUPS_STORAGE_KEY, collapsedSet);
    }

    function readExpandedSidebarGroups() {
        return readSidebarGroupSet(SIDEBAR_EXPANDED_GROUPS_STORAGE_KEY);
    }

    function writeExpandedSidebarGroups(expandedSet) {
        writeSidebarGroupSet(SIDEBAR_EXPANDED_GROUPS_STORAGE_KEY, expandedSet);
    }

    function setSidebarGroupExpanded(group, expanded) {
        if (!group) return;
        const toggle = group.querySelector('[data-sidebar-group-toggle]');
        const list = group.querySelector(':scope > ul');
        if (toggle) toggle.setAttribute('aria-expanded', expanded ? 'true' : 'false');
        if (list) {
            list.classList.toggle('hidden', !expanded);
            list.hidden = !expanded;
        }
    }

    function initSidebarGroups() {
        const collapsed = readCollapsedSidebarGroups();
        const expanded = readExpandedSidebarGroups();
        document.querySelectorAll('[data-sidebar-group]').forEach((group) => {
            if (group.dataset.sidebarUserToggled === 'true') {
                return;
            }
            const key = group.dataset.sidebarGroup;
            const isActive = group.dataset.groupActive === 'true';
            const defaultCollapsed = group.dataset.defaultCollapsed === 'true';
            if (isActive) {
                setSidebarGroupExpanded(group, true);
            } else if (key && collapsed.has(key)) {
                setSidebarGroupExpanded(group, false);
            } else if (key && expanded.has(key)) {
                setSidebarGroupExpanded(group, true);
            } else {
                setSidebarGroupExpanded(group, !defaultCollapsed);
            }
        });
    }

    function syncInviteRowState(container) {
        if (!container) return;
        const rows = Array.from(container.querySelectorAll('[data-invite-row]'));
        const maxRows = Number.parseInt(container.dataset.maxRows || '5', 10) || 5;
        rows.forEach((row, idx) => {
            row.querySelectorAll('label[for], input[id], select[id]').forEach((el) => {
                if (el.tagName === 'LABEL') {
                    const base = el.dataset.baseFor || el.getAttribute('for');
                    if (base) {
                        const cleanBase = el.dataset.baseFor || base.replace(/-\d+$/, '');
                        el.dataset.baseFor = cleanBase;
                        el.setAttribute('for', `${cleanBase}-${idx}`);
                    }
                } else {
                    const base = el.dataset.baseId || el.id;
                    if (base) {
                        const cleanBase = el.dataset.baseId || base.replace(/-\d+$/, '');
                        el.dataset.baseId = cleanBase;
                        el.id = `${cleanBase}-${idx}`;
                    }
                }
            });
            const removeBtn = row.querySelector('[data-invite-remove-row]');
            if (removeBtn) {
                removeBtn.disabled = rows.length <= 1;
                removeBtn.classList.toggle('opacity-50', rows.length <= 1);
            }
        });
        document.querySelectorAll('[data-invite-add-row]').forEach((addBtn) => {
            const btnMax = Number.parseInt(addBtn.dataset.maxRows || String(maxRows), 10) || maxRows;
            addBtn.disabled = rows.length >= btnMax;
        });
    }

    const ORG_HEX_COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;

    function toSafeOrgLogoUrl(raw) {
        if (typeof raw !== 'string') return null;
        const trimmed = raw.trim();
        if (!trimmed || /[\u0000-\u001f\u007f\s\\<>'"`()]/.test(trimmed)) return null;
        if (trimmed.startsWith('/')) {
            if (trimmed.startsWith('//')) return null;
            try {
                const parsed = new URL(trimmed, window.location.origin);
                if (parsed.origin !== window.location.origin) return null;
                if (!parsed.pathname.startsWith('/') || parsed.pathname.startsWith('//')) return null;
                return '/' + parsed.pathname.replace(/^\/+/, '') + parsed.search;
            } catch (_) {
                return null;
            }
        }
        try {
            const parsed = new URL(trimmed);
            if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) {
                return null;
            }
            return 'https://' + parsed.host + parsed.pathname + parsed.search;
        } catch (_) {
            return null;
        }
    }

    function relativeLuminance(hex) {
        const r = Number.parseInt(hex.slice(1, 3), 16) / 255;
        const g = Number.parseInt(hex.slice(3, 5), 16) / 255;
        const b = Number.parseInt(hex.slice(5, 7), 16) / 255;
        const toLinear = (c) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
        return (0.2126 * toLinear(r)) + (0.7152 * toLinear(g)) + (0.0722 * toLinear(b));
    }

    function contrastingForeground(hex) {
        return relativeLuminance(hex) > 0.179 ? '#09090b' : '#fafafa';
    }

    function syncOrgColorWrap(input, picker, rawHex) {
        const valid = ORG_HEX_COLOR_PATTERN.test(rawHex);
        const wrap = picker ? picker.closest('.org-color-swatch, .color-swatch-wrap') : null;
        if (wrap) {
            wrap.dataset.empty = valid ? 'false' : 'true';
        }
        if (picker && valid) {
            picker.value = rawHex.toLowerCase();
        }
        if (input && input.value !== rawHex && valid) {
            input.value = rawHex.toLowerCase();
        }
        return valid ? rawHex.toLowerCase() : '';
    }

    function setOrgLogoVisibility(imgEl, fallbackEl, showImg) {
        if (imgEl) {
            imgEl.hidden = !showImg;
            imgEl.classList.toggle('hidden', !showImg);
        }
        if (fallbackEl) {
            fallbackEl.hidden = showImg;
            fallbackEl.classList.toggle('hidden', showImg);
        }
    }

    function syncOrgLogoSlot(imgEl, fallbackEl, rawUrl) {
        if (!(imgEl instanceof HTMLImageElement) || !fallbackEl) return;

        const safeUrl = toSafeOrgLogoUrl(rawUrl);
        if (!safeUrl || !(safeUrl.startsWith('https://') || (safeUrl.startsWith('/') && !safeUrl.startsWith('//')))) {
            imgEl.dataset.orgLogoUrl = '';
            imgEl.removeAttribute('src');
            setOrgLogoVisibility(imgEl, fallbackEl, false);
            return;
        }

        if (imgEl.dataset.orgLogoUrl === safeUrl) {
            if (imgEl.complete) {
                setOrgLogoVisibility(imgEl, fallbackEl, imgEl.naturalWidth > 0);
            }
            return;
        }

        const nextImg = document.createElement('img');
        nextImg.className = imgEl.className;
        nextImg.alt = imgEl.alt || '';
        if (imgEl.hasAttribute('data-org-logo-img')) {
            nextImg.dataset.orgLogoImg = '';
        }
        if (imgEl.hasAttribute('data-org-preview-logo')) {
            nextImg.dataset.orgPreviewLogo = '';
        }
        nextImg.dataset.orgLogoUrl = safeUrl;
        setOrgLogoVisibility(nextImg, fallbackEl, false);
        nextImg.addEventListener('load', () => {
            const validLoad = Boolean(nextImg.dataset.orgLogoUrl) && nextImg.naturalWidth > 0;
            setOrgLogoVisibility(nextImg, fallbackEl, validLoad);
        });
        nextImg.addEventListener('error', () => {
            setOrgLogoVisibility(nextImg, fallbackEl, false);
        });
        imgEl.replaceWith(nextImg);
        nextImg.src = safeUrl;
        if (nextImg.complete && nextImg.naturalWidth > 0) {
            setOrgLogoVisibility(nextImg, fallbackEl, true);
        }
    }

    function syncOrgBrandingPreview(root) {
        if (!root) return;
        const logoInput = root.querySelector('[data-org-logo-input]');
        const primaryInput = root.querySelector('[data-org-primary-input]');
        const primaryPicker = root.querySelector('[data-org-primary-picker]');
        const bgInput = root.querySelector('[data-org-bg-input]');
        const bgPicker = root.querySelector('[data-org-bg-picker]');
        const surface = root.querySelector('[data-org-preview-surface]');
        const fieldLogoImg = root.querySelector('[data-org-logo-img]');
        const fieldLogoFallback = root.querySelector('[data-org-logo-fallback]');
        const previewLogoImg = root.querySelector('[data-org-preview-logo]');
        const previewLogoFallback = root.querySelector('[data-org-preview-default-logo]');

        const rawLogo = logoInput ? logoInput.value.trim() : (root.dataset.initialLogo || '');
        syncOrgLogoSlot(fieldLogoImg, fieldLogoFallback, rawLogo);
        syncOrgLogoSlot(previewLogoImg, previewLogoFallback, rawLogo);

        const primaryHex = syncOrgColorWrap(null, primaryPicker, primaryInput ? primaryInput.value.trim() : '');
        const bgHex = syncOrgColorWrap(null, bgPicker, bgInput ? bgInput.value.trim() : '');

        if (surface) {
            if (primaryHex) {
                surface.style.setProperty('--primary', primaryHex);
                surface.style.setProperty('--primary-foreground', contrastingForeground(primaryHex));
            } else {
                surface.style.removeProperty('--primary');
                surface.style.removeProperty('--primary-foreground');
            }
            if (bgHex) {
                surface.style.setProperty('--org-preview-bg', bgHex);
            } else {
                surface.style.removeProperty('--org-preview-bg');
            }
        }
    }

    function initOrgBrandingPreviews() {
        document.querySelectorAll('[data-org-branding-root]').forEach((root) => {
            syncOrgBrandingPreview(root);
        });
        document.querySelectorAll('[data-org-header-logo-root]').forEach((root) => {
            syncOrgLogoSlot(
                root.querySelector('[data-org-logo-img]'),
                root.querySelector('[data-org-logo-fallback]'),
                root.dataset.orgHeaderLogoRoot || ''
            );
        });
    }

    function initInviteRows() {
        document.querySelectorAll('[data-invite-rows]').forEach((container) => {
            syncInviteRowState(container);
        });
    }

    function initResendCooldownButtons() {
        document.querySelectorAll('[data-resend-cooldown]').forEach((btn) => {
            if (btn.dataset.cooldownBound === 'true') return;
            let remaining = Number.parseInt(btn.dataset.resendCooldown || '0', 10);
            if (!Number.isFinite(remaining) || remaining <= 0) return;
            btn.dataset.cooldownBound = 'true';
            const readyLabel = btn.dataset.resendLabel || btn.textContent || 'Resend code';
            const waitTpl = btn.dataset.resendWaitLabel || 'Resend code in {0}s';
            btn.disabled = true;
            btn.textContent = waitTpl.replace('{0}', String(remaining));
            const timer = setInterval(() => {
                if (!btn.isConnected) {
                    clearInterval(timer);
                    return;
                }
                remaining -= 1;
                if (remaining <= 0) {
                    clearInterval(timer);
                    btn.dataset.resendCooldown = '0';
                    btn.textContent = readyLabel;
                    btn.disabled = false;
                } else {
                    btn.dataset.resendCooldown = String(remaining);
                    btn.textContent = waitTpl.replace('{0}', String(remaining));
                }
            }, 1000);
        });
    }

    document.addEventListener('DOMContentLoaded', () => {
        drainFlashToasts();
        initSidebarGroups();
        syncTurnstileWidgets(false);
        syncAttackProtectionControls();
        initLineNumberedEditors();
        initDurationHints();
        hydrateEmailPreviews();
        initOrgBrandingPreviews();
        initInviteRows();
        initResendCooldownButtons();
        openAutoDialogs();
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
        closeActiveScPopover(false);
    }, { passive: true });

    window.addEventListener('scroll', (e) => {
        if (activeTableDropdown && !(e.target instanceof Node && activeTableDropdown.contains(e.target))) {
            closeActiveTableDropdown(false);
        }
        if (activeScPopover && !(e.target instanceof Node && activeScPopover.contains(e.target))) {
            closeActiveScPopover(false);
        }
    }, { capture: true, passive: true });

    function updateCsrfMetaValues(token, headerName) {
        if (!token) return;
        let tokenMeta = document.querySelector('meta[name="_csrf"]');
        if (!tokenMeta) {
            tokenMeta = document.createElement('meta');
            tokenMeta.name = '_csrf';
            document.head.appendChild(tokenMeta);
        }
        tokenMeta.content = token;

        let headerMeta = document.querySelector('meta[name="_csrf_header"]');
        if (headerName) {
            if (!headerMeta) {
                headerMeta = document.createElement('meta');
                headerMeta.name = '_csrf_header';
                document.head.appendChild(headerMeta);
            }
            headerMeta.content = headerName;
        }

        const effectiveHeader = headerName || (headerMeta && headerMeta.content) || 'X-CSRF-TOKEN';
        document.querySelectorAll('main[hx-boost="true"]').forEach((main) => {
            main.dataset.csrfToken = token;
            main.dataset.csrfHeader = effectiveHeader;
            main.setAttribute('hx-headers', JSON.stringify({ [effectiveHeader]: token }));
        });
    }

    function syncCsrfMetaFromHtmlResponse(serverResponse) {
        if (typeof serverResponse !== 'string' || !serverResponse.includes('name="_csrf"')) return;
        try {
            const parsed = new DOMParser().parseFromString(serverResponse, 'text/html');
            const freshToken = parsed.querySelector('meta[name="_csrf"]')?.getAttribute('content');
            const freshHeader = parsed.querySelector('meta[name="_csrf_header"]')?.getAttribute('content');
            if (freshToken) {
                updateCsrfMetaValues(freshToken, freshHeader || undefined);
            }
        } catch (_) {
            // Ignore malformed HTML snippets
        }
    }

    function syncCsrfMeta(root) {
        const scope = (root && typeof root.querySelector === 'function') ? root : document;
        const csrfHost = scope.querySelector('[data-csrf-token]')
            || (scope instanceof Element && scope.matches('[data-csrf-token]') ? scope : null)
            || document.querySelector('main[data-csrf-token]');
        if (csrfHost && csrfHost.dataset.csrfToken) {
            updateCsrfMetaValues(csrfHost.dataset.csrfToken, csrfHost.dataset.csrfHeader || undefined);
            return;
        }
        const csrfInput = scope.querySelector('input[name="_csrf"]') || document.querySelector('input[name="_csrf"]');
        if (csrfInput && csrfInput.value) {
            updateCsrfMetaValues(csrfInput.value, undefined);
        }
    }

    document.addEventListener('htmx:beforeSwap', (e) => {
        closeActiveTableDropdown(false);
        closeActiveScPopover(false);
        if (e.detail && e.detail.boosted && typeof e.detail.serverResponse === 'string') {
            const html = e.detail.serverResponse;
            if (html.includes('wb-auth-page') && !document.querySelector('.wb-auth-page')) {
                const targetUrl = e.detail.xhr && e.detail.xhr.responseURL;
                if (targetUrl) {
                    try {
                        const parsed = new URL(targetUrl, window.location.origin);
                        if (parsed.origin === window.location.origin) {
                            e.detail.shouldSwap = false;
                            window.location.assign(parsed.pathname + parsed.search + parsed.hash);
                            return;
                        }
                    } catch (_) {
                        // Fall through to default swap handling if URL is invalid
                    }
                }
            }
            syncCsrfMetaFromHtmlResponse(html);
        }
    });

    document.addEventListener('htmx:historyRestore', () => {
        closeActiveTableDropdown(false);
        closeActiveScPopover(false);
        resetAllLoadingButtons();
        syncCsrfMeta(document);
        initSidebarGroups();
        syncAttackProtectionControls();
        initLineNumberedEditors();
        initDurationHints();
        hydrateEmailPreviews();
        initOrgBrandingPreviews();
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
        const message = form.dataset.confirmMessage;
        if (!message) return;
        if (form.dataset.confirmApproved === 'true') {
            delete form.dataset.confirmApproved;
            return;
        }
        e.preventDefault();
        e.stopPropagation();
        wardenOpenConfirmDialog({
            title: form.dataset.confirmTitle || '',
            message,
            confirmLabel: form.dataset.confirmLabel || '',
            onConfirm: () => {
                form.dataset.confirmApproved = 'true';
                if (typeof form.requestSubmit === 'function') {
                    form.requestSubmit();
                } else {
                    form.submit();
                }
            }
        });
    }, true);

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
        if (detail.successful && detail.elt && detail.elt.dataset?.closeDialogOnSuccess) {
            const dialog = document.getElementById(detail.elt.dataset.closeDialogOnSuccess);
            if (dialog && dialog.open && typeof dialog.close === 'function') {
                dialog.close();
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
        const openDialogBtn = e.target?.closest?.('[data-open-dialog]');
        if (openDialogBtn) {
            const dialogId = openDialogBtn.dataset.openDialog;
            const dialog = dialogId ? document.getElementById(dialogId) : null;
            if (dialog && typeof dialog.showModal === 'function') {
                if (!dialog.dataset.dialogCloseBound) {
                    dialog.dataset.dialogCloseBound = 'true';
                    dialog.addEventListener('close', () => resetDialogOnClose(dialog));
                }
                if (!dialog.open) {
                    dialog.showModal();
                }
                const orgSearch = dialog.querySelector('[data-org-candidates-search="true"]');
                if (orgSearch) {
                    orgSearch.value = '';
                    orgSearch.dispatchEvent(new CustomEvent('warden:org-candidates-load', { bubbles: true }));
                }
            }
            return;
        }
        const closeDialogBtn = e.target?.closest?.('[data-close-dialog]');
        if (closeDialogBtn) {
            const dialogId = closeDialogBtn.dataset.closeDialog;
            const dialog = dialogId ? document.getElementById(dialogId) : null;
            if (dialog && dialog.open && typeof dialog.close === 'function') {
                dialog.close();
            }
            return;
        }
        const orgColorClearBtn = e.target?.closest?.('[data-org-color-clear]');
        if (orgColorClearBtn) {
            const inputId = orgColorClearBtn.dataset.orgColorClear;
            const input = inputId ? document.getElementById(inputId) : null;
            if (input) {
                input.value = '';
                syncOrgBrandingPreview(input.closest('[data-org-branding-root]'));
            }
            return;
        }
        const sidebarGroupToggle = e.target?.closest?.('[data-sidebar-group-toggle]');
        if (sidebarGroupToggle) {
            const group = sidebarGroupToggle.closest('[data-sidebar-group]');
            const key = sidebarGroupToggle.dataset.sidebarGroupToggle;
            const expanded = sidebarGroupToggle.getAttribute('aria-expanded') === 'true';
            const nextExpanded = !expanded;
            if (group) {
                group.dataset.sidebarUserToggled = 'true';
            }
            setSidebarGroupExpanded(group, nextExpanded);
            if (key) {
                const collapsed = readCollapsedSidebarGroups();
                const expandedSet = readExpandedSidebarGroups();
                if (nextExpanded) {
                    collapsed.delete(key);
                    expandedSet.add(key);
                } else {
                    collapsed.add(key);
                    expandedSet.delete(key);
                }
                writeCollapsedSidebarGroups(collapsed);
                writeExpandedSidebarGroups(expandedSet);
            }
            return;
        }
        const smtpPresetBtn = e.target?.closest?.('[data-smtp-preset]');
        if (smtpPresetBtn) {
            const hostInput = document.getElementById('smtp-host');
            const portInput = document.getElementById('smtp-port');
            const usernameInput = document.getElementById('smtp-username');
            const starttlsInput = document.getElementById('smtp-starttls');
            const sslInput = document.getElementById('smtp-ssl');
            if (hostInput) hostInput.value = smtpPresetBtn.dataset.smtpHost || '';
            if (portInput && smtpPresetBtn.dataset.smtpPort) portInput.value = smtpPresetBtn.dataset.smtpPort;
            if (usernameInput && smtpPresetBtn.dataset.smtpPreset !== 'custom') {
                if (smtpPresetBtn.dataset.smtpUsername !== undefined) {
                    usernameInput.value = smtpPresetBtn.dataset.smtpUsername;
                }
            }
            if (starttlsInput) starttlsInput.checked = smtpPresetBtn.dataset.smtpStarttls === 'true';
            if (sslInput) sslInput.checked = smtpPresetBtn.dataset.smtpSsl === 'true';
            if (hostInput && smtpPresetBtn.dataset.smtpPreset === 'custom') {
                hostInput.focus();
            }
            return;
        }
        const emailTabBtn = e.target?.closest?.('[data-email-tab]');
        if (emailTabBtn) {
            const mode = emailTabBtn.dataset.emailTab;
            document.querySelectorAll('[data-email-tab]').forEach((btn) => {
                btn.setAttribute('aria-selected', btn === emailTabBtn ? 'true' : 'false');
            });
            const editorPanel = document.getElementById('email-panel-editor');
            const previewPanel = document.getElementById('email-panel-preview');
            if (editorPanel) editorPanel.classList.toggle('hidden', mode !== 'editor');
            if (previewPanel) previewPanel.classList.toggle('hidden', mode !== 'preview');
            if (mode === 'preview') {
                hydrateEmailPreviews();
            }
            return;
        }
        const emailBodyModeBtn = e.target?.closest?.('[data-email-body-mode]');
        if (emailBodyModeBtn) {
            const mode = emailBodyModeBtn.dataset.emailBodyMode;
            document.querySelectorAll('[data-email-body-mode]').forEach((btn) => {
                btn.dataset.active = btn === emailBodyModeBtn ? 'true' : 'false';
            });
            document.querySelectorAll('[data-email-body-panel]').forEach((panel) => {
                panel.classList.toggle('hidden', panel.dataset.emailBodyPanel !== mode);
            });
            if (mode === 'html') {
                initLineNumberedEditors();
            }
            return;
        }
        const rowHref = e.target?.closest?.('tr[data-row-href]');
        if (rowHref && !e.target?.closest?.('a, button, input, label, select, textarea, summary')) {
            const link = rowHref.querySelector('a[href]');
            if (link) {
                link.click();
                return;
            }
            const href = rowHref.dataset.rowHref;
            if (href) {
                window.location.assign(href);
                return;
            }
        }
        const scClearBtn = e.target?.closest?.('[data-sc-multiselect-clear]');
        if (scClearBtn) {
            const root = scClearBtn.closest('[data-sc-popover-root]');
            if (root) {
                root.querySelectorAll('input[type="checkbox"][data-sc-option-checkbox]').forEach((cb) => {
                    cb.checked = false;
                });
                updateScMultiselectSummary(root);
            }
            return;
        }
        const scTrigger = e.target?.closest?.('[data-sc-popover-trigger]');
        if (scTrigger) {
            const root = scTrigger.closest('[data-sc-popover-root]');
            const panel = root ? root.querySelector('[data-sc-popover-panel]') : null;
            if (root && panel) {
                const opening = panel.hidden;
                closeActiveScPopover(false);
                if (opening) {
                    panel.hidden = false;
                    scTrigger.setAttribute('aria-expanded', 'true');
                    updateScMultiselectSummary(root);
                    positionScPopover(root);
                    const search = panel.querySelector('[data-sc-multiselect-search]');
                    if (search) search.focus();
                }
            }
            return;
        }
        if (activeScPopover && !(e.target instanceof Node && activeScPopover.contains(e.target))) {
            closeActiveScPopover(false);
        }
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
        const inviteAddBtn = e.target?.closest?.('[data-invite-add-row]');
        if (inviteAddBtn) {
            const container = document.querySelector('[data-invite-rows]');
            if (container) {
                const rows = container.querySelectorAll('[data-invite-row]');
                const maxRows = Number.parseInt(inviteAddBtn.dataset.maxRows || container.dataset.maxRows || '5', 10) || 5;
                if (rows.length < maxRows && rows.length > 0) {
                    const clone = rows[rows.length - 1].cloneNode(true);
                    clone.querySelectorAll('input').forEach((input) => {
                        input.value = '';
                        input.removeAttribute('aria-invalid');
                    });
                    clone.querySelectorAll('select').forEach((select) => {
                        select.selectedIndex = 0;
                    });
                    container.appendChild(clone);
                    syncInviteRowState(container);
                    const firstInput = clone.querySelector('input[type="email"], input[type="text"]');
                    if (firstInput) firstInput.focus();
                }
            }
            return;
        }
        const inviteRemoveBtn = e.target?.closest?.('[data-invite-remove-row]');
        if (inviteRemoveBtn) {
            const row = inviteRemoveBtn.closest('[data-invite-row]');
            const container = row ? row.closest('[data-invite-rows]') : null;
            if (row && container) {
                const rows = container.querySelectorAll('[data-invite-row]');
                if (rows.length > 1) {
                    row.remove();
                    syncInviteRowState(container);
                }
            }
            return;
        }
        const localeLink = e.target?.closest?.('[data-locale-switch]');
        if (localeLink) {
            const lang = localeLink.dataset.localeSwitch;
            if (lang) {
                e.preventDefault();
                const url = new URL(window.location.href);
                url.searchParams.set('lang', lang);
                window.location.assign(url.toString());
            }
            return;
        }
        const copyBtn = e.target?.closest?.('[data-copy-value]');
        if (copyBtn) {
            wardenCopy(copyBtn);
            return;
        }
        const downloadBtn = e.target?.closest?.('[data-download-value]');
        if (downloadBtn) {
            const content = downloadBtn.dataset.downloadValue || '';
            const rawFilename = downloadBtn.dataset.downloadFilename || '';
            const filename = rawFilename.replace(/[^a-zA-Z0-9._-]/g, '-') || 'warden-recovery-codes.txt';
            const blob = new Blob([content + '\n'], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href = url;
            link.download = filename;
            document.body.appendChild(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            return;
        }
        const appIdsTab = e.target?.closest?.('[data-app-ids-tab]');
        if (appIdsTab) {
            const container = appIdsTab.closest('[data-app-ids-root]');
            if (container) {
                const target = appIdsTab.dataset.appIdsTab;
                container.querySelectorAll('[data-app-ids-tab]').forEach((btn) => {
                    const active = btn.dataset.appIdsTab === target;
                    btn.dataset.active = active ? 'true' : 'false';
                    btn.setAttribute('aria-selected', active ? 'true' : 'false');
                });
                container.querySelectorAll('[data-app-ids-panel]').forEach((panel) => {
                    panel.classList.toggle('hidden', panel.dataset.appIdsPanel !== target);
                });
            }
        }
    });

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && activeScPopover) {
            closeActiveScPopover(true);
        }
    });

    document.addEventListener('input', function (e) {
        const orgBrandingRoot = e.target?.closest?.('[data-org-branding-root]');
        if (orgBrandingRoot) {
            if (e.target.matches?.('[data-org-primary-picker]')) {
                const input = orgBrandingRoot.querySelector('[data-org-primary-input]');
                if (input) input.value = e.target.value;
                syncOrgBrandingPreview(orgBrandingRoot);
                return;
            }
            if (e.target.matches?.('[data-org-bg-picker]')) {
                const input = orgBrandingRoot.querySelector('[data-org-bg-input]');
                if (input) input.value = e.target.value;
                syncOrgBrandingPreview(orgBrandingRoot);
                return;
            }
            if (e.target.matches?.('[data-org-logo-input], [data-org-primary-input], [data-org-bg-input]')) {
                syncOrgBrandingPreview(orgBrandingRoot);
                return;
            }
        }
        const lineEditor = e.target?.closest?.('textarea[data-line-numbered-editor]');
        if (lineEditor) {
            updateLineNumberGutter(lineEditor);
            return;
        }
        const durationInput = e.target?.closest?.('input[data-duration-seconds-input]');
        if (durationInput) {
            updateDurationHint(durationInput);
            return;
        }
        const varSearch = e.target?.closest?.('[data-var-search-input]');
        if (varSearch) {
            filterEmailVariables(varSearch);
            return;
        }
        const apiScopeSearch = e.target?.closest?.('[data-api-scope-search]');
        if (apiScopeSearch) {
            filterApiScopes(apiScopeSearch);
            return;
        }
        const search = e.target?.closest?.('[data-sc-multiselect-search]');
        if (search) {
            filterScMultiselectOptions(search);
        }
    });

    document.addEventListener('pointerover', function (e) {
        const band = e.target?.closest?.('.warden-chart-hit');
        if (band) {
            showChartTooltip(band);
        }
    });

    document.addEventListener('pointerout', function (e) {
        const band = e.target?.closest?.('.warden-chart-hit');
        if (!band) return;
        const chartRoot = band.closest('[data-warden-chart]');
        const related = e.relatedTarget;
        if (chartRoot && related instanceof Node && related.closest?.('.warden-chart-hit')?.closest?.('[data-warden-chart]') === chartRoot) {
            return;
        }
        hideChartTooltip(chartRoot);
    });

    document.addEventListener('focusin', function (e) {
        const band = e.target?.closest?.('.warden-chart-hit');
        if (band) {
            showChartTooltip(band);
        }
    });

    document.addEventListener('focusout', function (e) {
        const band = e.target?.closest?.('.warden-chart-hit');
        if (band) {
            hideChartTooltip(band.closest('[data-warden-chart]'));
        }
    });

    document.addEventListener('change', function (e) {
        const scCheckbox = e.target?.closest?.('input[type="checkbox"][data-sc-option-checkbox]');
        if (scCheckbox) {
            updateScMultiselectSummary(scCheckbox.closest('[data-sc-popover-root]'));
            return;
        }
        const masterToggle = e.target?.closest?.('[data-master-toggle]');
        if (masterToggle) {
            syncMasterTogglePill(masterToggle);
        }
        const emailStatusToggle = e.target?.closest?.('[data-email-status-toggle]');
        if (emailStatusToggle) {
            syncEmailStatusBadge(emailStatusToggle);
        }
        const apiChannelToggle = e.target?.closest?.('[data-api-channel-toggle]');
        if (apiChannelToggle) {
            syncApiChannelPanel(apiChannelToggle);
        }
        const radioInput = e.target?.closest?.('input[type="radio"]');
        if (radioInput && document.querySelector('[data-reveal-for-radio], [data-reveal-any-radio]')) {
            syncAttackProtectionControls();
        }
        const revealSelect = e.target?.closest?.('select');
        if (revealSelect && document.querySelector('[data-reveal-for-select]')) {
            syncAttackProtectionControls();
        }
        const autoSubmit = e.target?.closest?.('[data-auto-submit]');
        if (!autoSubmit) return;
        const form = autoSubmit.closest('form');
        if (!form) return;
        if (typeof form.requestSubmit === 'function') {
            form.requestSubmit();
        } else {
            form.submit();
        }
    });

    document.addEventListener('htmx:afterSwap', function (e) {
        if (window.basecoat && typeof window.basecoat.initAll === 'function') {
            window.basecoat.initAll();
        }
        syncCsrfMeta(e.detail?.target || document);
        drainFlashToasts();
        initSidebarGroups();
        syncTurnstileWidgets(true);
        syncAttackProtectionControls();
        initLineNumberedEditors();
        initDurationHints();
        hydrateEmailPreviews();
        initOrgBrandingPreviews();
        initInviteRows();
        initResendCooldownButtons();
        openAutoDialogs();
        if (document.querySelector('[data-admin-passkeys], [data-passkey-account]')) {
            wardenEnsureScript('/js/passkeys.js');
        }
    });

    document.addEventListener('htmx:afterSettle', function () {
        initSidebarGroups();
        syncAttackProtectionControls();
    });

    document.addEventListener('htmx:confirm', function (e) {
        if (!e.detail || !e.detail.question) return;
        e.preventDefault();
        const elt = e.detail.elt;
        const ds = elt && elt.dataset ? elt.dataset : {};
        wardenOpenConfirmDialog({
            title: ds.confirmTitle || '',
            message: e.detail.question,
            confirmLabel: ds.confirmLabel || ds.confirmAction || '',
            onConfirm: () => e.detail.issueRequest(true)
        });
    });
})();
