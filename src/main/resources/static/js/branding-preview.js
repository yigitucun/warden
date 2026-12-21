(function () {
    const HEX_PATTERN = /^#[0-9a-fA-F]{6}$/;
    const RADIUS_MAP = {
        sharp: '0px',
        sm: '0.25rem',
        md: '0.625rem',
        lg: '0.75rem',
        xl: '1rem'
    };

    const DARK_LUMINANCE = relativeLuminance('#0a0a0a');

    function linearizeChannel(channel) {
        return channel <= 0.04045
            ? channel / 12.92
            : Math.pow((channel + 0.055) / 1.055, 2.4);
    }

    function relativeLuminance(hex) {
        const r = parseInt(hex.slice(1, 3), 16) / 255;
        const g = parseInt(hex.slice(3, 5), 16) / 255;
        const b = parseInt(hex.slice(5, 7), 16) / 255;
        return 0.2126 * linearizeChannel(r)
            + 0.7152 * linearizeChannel(g)
            + 0.0722 * linearizeChannel(b);
    }

    function contrastRatio(l1, l2) {
        const lighter = Math.max(l1, l2);
        const darker = Math.min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
    }

    function computePrimaryForeground(hex) {
        const bgLum = relativeLuminance(hex);
        return contrastRatio(1.0, bgLum) >= contrastRatio(bgLum, DARK_LUMINANCE)
            ? '#ffffff'
            : '#0a0a0a';
    }

    function isSafePreviewAssetUrl(url) {
        if (!url) return false;
        const trimmed = url.trim();
        if (!trimmed || /[\x00-\x1f\x7f\s\\]/.test(trimmed)) return false;
        if (trimmed.startsWith('/')) return !trimmed.startsWith('//');
        return /^https:\/\/[^/\s]+/i.test(trimmed);
    }

    function validHex(value) {
        if (!value) return null;
        const trimmed = value.trim();
        return HEX_PATTERN.test(trimmed) ? trimmed.toLowerCase() : null;
    }

    function getState() {
        const root = document.getElementById('branding-preview-root');
        if (!root) return null;
        if (!root._brandingState) {
            root._brandingState = {
                theme: document.documentElement.classList.contains('dark') ? 'dark' : 'light',
                screen: 'login'
            };
        }
        return root._brandingState;
    }

    function fieldValue(id) {
        const el = document.getElementById(id);
        return el ? el.value.trim() : '';
    }

    function updatePreview() {
        const root = document.getElementById('branding-preview-root');
        const state = getState();
        if (!root || !state) return;

        const surface = root.querySelector('[data-preview-surface]');
        if (!surface) return;

        const isDark = state.theme === 'dark';
        surface.classList.toggle('dark', isDark);

        // Update theme buttons
        root.querySelectorAll('[data-preview-theme]').forEach(btn => {
            const active = btn.dataset.previewTheme === state.theme;
            btn.dataset.variant = active ? 'secondary' : 'ghost';
            btn.setAttribute('aria-pressed', active ? 'true' : 'false');
        });

        // Update screen tabs and panels
        root.querySelectorAll('[data-preview-screen]').forEach(btn => {
            const active = btn.dataset.previewScreen === state.screen;
            btn.dataset.variant = active ? 'secondary' : 'ghost';
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        root.querySelectorAll('[data-preview-panel]').forEach(panel => {
            panel.classList.toggle('hidden', panel.dataset.previewPanel !== state.screen);
        });
        ['login', 'consent', 'device'].forEach(name => {
            const sub = root.querySelector(`[data-preview-subtitle-${name}]`);
            if (sub) sub.classList.toggle('hidden', state.screen !== name);
        });

        // Brand display name
        const displayName = fieldValue('branding-display-name');
        const fallbackAppName = root.dataset.defaultAppName || 'Warden';
        const brandNameEl = root.querySelector('[data-preview-brand-name]');
        if (brandNameEl) {
            brandNameEl.textContent = displayName || fallbackAppName;
        }

        // Logo (light/dark aware with safe URL check)
        const lightLogo = fieldValue('branding-logo-url');
        const darkLogo = fieldValue('branding-logo-dark-url');
        const chosenLogo = isDark ? (darkLogo || lightLogo) : (lightLogo || darkLogo);
        const logoImg = root.querySelector('[data-preview-logo]');
        const defaultLogo = root.querySelector('[data-preview-default-logo]');
        if (logoImg && defaultLogo) {
            if (isSafePreviewAssetUrl(chosenLogo)) {
                if (logoImg.getAttribute('src') !== chosenLogo) {
                    logoImg.setAttribute('src', chosenLogo);
                }
                logoImg.setAttribute('alt', displayName || fallbackAppName);
                logoImg.classList.remove('hidden');
                defaultLogo.classList.add('hidden');
            } else {
                logoImg.removeAttribute('src');
                logoImg.classList.add('hidden');
                defaultLogo.classList.remove('hidden');
            }
        }

        // CSS variables scoped strictly to the preview surface
        const primary = isDark ? validHex(fieldValue('branding-primary-dark')) : validHex(fieldValue('branding-primary-light'));
        const pageBg = isDark ? validHex(fieldValue('branding-page-bg-dark')) : validHex(fieldValue('branding-page-bg-light'));
        const cardBg = isDark ? validHex(fieldValue('branding-card-bg-dark')) : validHex(fieldValue('branding-card-bg-light'));
        const radiusKey = fieldValue('branding-border-radius').toLowerCase();
        const radiusCss = RADIUS_MAP[radiusKey] || null;

        setOrRemoveVar(surface, '--primary', primary);
        setOrRemoveVar(surface, '--primary-foreground', primary ? computePrimaryForeground(primary) : null);
        setOrRemoveVar(surface, '--background', pageBg);
        setOrRemoveVar(surface, '--card', cardBg);
        setOrRemoveVar(surface, '--radius', radiusCss);

        // Footer text and links
        const footerText = fieldValue('branding-footer-text');
        const supportUrl = fieldValue('branding-support-url');
        const privacyUrl = fieldValue('branding-privacy-url');
        const termsUrl = fieldValue('branding-terms-url');
        const hasLinks = Boolean(supportUrl || privacyUrl || termsUrl);
        const hasFooter = Boolean(footerText || hasLinks);

        const footerEl = root.querySelector('[data-preview-footer]');
        const footerTextEl = root.querySelector('[data-preview-footer-text]');
        const footerLinksEl = root.querySelector('[data-preview-footer-links]');
        if (footerEl) footerEl.classList.toggle('hidden', !hasFooter);
        if (footerTextEl) {
            footerTextEl.textContent = footerText;
            footerTextEl.classList.toggle('hidden', !footerText);
        }
        if (footerLinksEl) footerLinksEl.classList.toggle('hidden', !hasLinks);
        toggleEl(root.querySelector('[data-preview-link-support]'), Boolean(supportUrl));
        toggleEl(root.querySelector('[data-preview-link-privacy]'), Boolean(privacyUrl));
        toggleEl(root.querySelector('[data-preview-link-terms]'), Boolean(termsUrl));
    }

    function setOrRemoveVar(el, name, value) {
        if (value) {
            el.style.setProperty(name, value);
        } else {
            el.style.removeProperty(name);
        }
    }

    function toggleEl(el, show) {
        if (el) el.classList.toggle('hidden', !show);
    }

    function bindEvents() {
        const root = document.getElementById('branding-preview-root');
        if (root && !root.dataset.previewBound) {
            root.dataset.previewBound = 'true';
            const logoImg = root.querySelector('[data-preview-logo]');
            const defaultLogo = root.querySelector('[data-preview-default-logo]');
            if (logoImg && defaultLogo) {
                logoImg.addEventListener('error', function () {
                    logoImg.classList.add('hidden');
                    defaultLogo.classList.remove('hidden');
                });
            }
            root.addEventListener('click', function (e) {
                const themeBtn = e.target?.closest?.('[data-preview-theme]');
                if (themeBtn) {
                    const state = getState();
                    if (state) {
                        state.theme = themeBtn.dataset.previewTheme;
                        updatePreview();
                    }
                    return;
                }
                const screenBtn = e.target?.closest?.('[data-preview-screen]');
                if (screenBtn) {
                    const state = getState();
                    if (state) {
                        state.screen = screenBtn.dataset.previewScreen;
                        updatePreview();
                    }
                }
            });
        }

        const form = document.getElementById('realm-branding-form');
        if (form && !form.dataset.previewBound) {
            form.dataset.previewBound = 'true';
            form.addEventListener('input', function (e) {
                const target = e.target;
                if (!target) return;
                if (target.dataset && target.dataset.colorPickerFor) {
                    const hexInput = document.getElementById(target.dataset.colorPickerFor);
                    if (hexInput) hexInput.value = target.value.toLowerCase();
                } else if (target.id && validHex(target.value)) {
                    const picker = form.querySelector(`[data-color-picker-for="${target.id}"]`);
                    if (picker) picker.value = target.value.toLowerCase();
                }
                updatePreview();
            });
            form.addEventListener('change', updatePreview);
            form.addEventListener('click', function (e) {
                const clearBtn = e.target?.closest?.('[data-color-clear]');
                if (!clearBtn) return;
                const inputId = clearBtn.dataset.colorClear;
                const hexInput = document.getElementById(inputId);
                if (hexInput) hexInput.value = '';
                const picker = form.querySelector(`[data-color-picker-for="${inputId}"]`);
                if (picker && clearBtn.dataset.defaultPicker) {
                    picker.value = clearBtn.dataset.defaultPicker;
                }
                updatePreview();
            });
        }
    }

    function init() {
        bindEvents();
        updatePreview();
    }

    window.wardenBrandingPreview = { init: init };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
