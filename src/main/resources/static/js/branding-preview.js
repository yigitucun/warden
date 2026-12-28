(function () {
    const HEX_PATTERN = /^#[0-9a-fA-F]{6}$/;
    const RADIUS_MAP = {
        sharp: '0px',
        sm: '0.25rem',
        md: '0.625rem',
        lg: '0.75rem',
        xl: '1rem'
    };
    const SCREEN_PATH_MAP = {
        login: '/login',
        consent: '/oauth2/consent',
        device: '/oauth2/device_verification'
    };
    const COLOR_INPUT_IDS = [
        'branding-primary-light',
        'branding-primary-dark',
        'branding-page-bg-light',
        'branding-page-bg-dark',
        'branding-card-bg-light',
        'branding-card-bg-dark'
    ];
    const ASSET_URL_INPUT_IDS = [
        'branding-logo-url',
        'branding-logo-dark-url',
        'branding-favicon-url'
    ];
    const HTTPS_URL_INPUT_IDS = [
        'branding-privacy-url',
        'branding-terms-url'
    ];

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

    function toSafePreviewAssetUrl(url) {
        if (typeof url !== 'string') return null;
        const trimmed = url.trim();
        if (!trimmed || /[\x00-\x1f\x7f\s\\<>'"`]/.test(trimmed)) return null;
        if (trimmed.startsWith('/')) {
            if (trimmed.startsWith('//')) return null;
            try {
                const parsed = new URL(trimmed, window.location.origin);
                if (parsed.origin !== window.location.origin) return null;
                if (!parsed.pathname.startsWith('/') || parsed.pathname.startsWith('//')) return null;
                return '/' + parsed.pathname.replace(/^\/+/, '') + parsed.search;
            } catch {
                return null;
            }
        }
        try {
            const parsed = new URL(trimmed);
            if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) {
                return null;
            }
            return 'https://' + parsed.host + parsed.pathname + parsed.search;
        } catch {
            return null;
        }
    }

    function isSafePreviewAssetUrl(url) {
        return toSafePreviewAssetUrl(url) !== null;
    }

    function isSafeHttpsUrl(url) {
        if (!url) return false;
        const trimmed = url.trim();
        if (!trimmed || /[\x00-\x1f\x7f\s\\]/.test(trimmed)) return false;
        return /^https:\/\/[^/\s]+/i.test(trimmed);
    }

    function isSafeSupportUrl(url) {
        if (!url) return false;
        const trimmed = url.trim();
        if (!trimmed || /[\x00-\x1f\x7f\s\\]/.test(trimmed)) return false;
        if (/^mailto:[^\s@?]+@[^\s@?]+\.[^\s@?]+(\?.*)?$/i.test(trimmed)) return true;
        return isSafeHttpsUrl(trimmed);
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
                screen: 'login',
                editorTab: 'identity'
            };
        }
        return root._brandingState;
    }

    function fieldValue(id) {
        const el = document.getElementById(id);
        return el ? el.value.trim() : '';
    }

    function selectedRadius() {
        const checked = document.querySelector('#realm-branding-form input[name="borderRadius"]:checked');
        return checked ? checked.value.trim().toLowerCase() : '';
    }

    function setEditorTab(tabName) {
        const form = document.getElementById('realm-branding-form');
        const state = getState();
        if (!form) return;
        const target = tabName || 'identity';
        if (state) state.editorTab = target;

        form.querySelectorAll('[data-branding-tab]').forEach(btn => {
            const active = btn.dataset.brandingTab === target;
            btn.dataset.active = active ? 'true' : 'false';
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        form.querySelectorAll('[data-branding-tab-panel]').forEach(panel => {
            panel.classList.toggle('hidden', panel.dataset.brandingTabPanel !== target);
        });
    }

    function detectInvalidTab() {
        const form = document.getElementById('realm-branding-form');
        if (!form || !form.querySelector('[data-branding-error="true"]')) return null;

        for (const id of ASSET_URL_INPUT_IDS) {
            const val = fieldValue(id);
            if (val && !isSafePreviewAssetUrl(val)) return 'identity';
        }
        const supportVal = fieldValue('branding-support-url');
        if (supportVal && !isSafeSupportUrl(supportVal)) return 'identity';
        for (const id of HTTPS_URL_INPUT_IDS) {
            const val = fieldValue(id);
            if (val && !isSafeHttpsUrl(val)) return 'identity';
        }
        for (const id of COLOR_INPUT_IDS) {
            const val = fieldValue(id);
            if (val && !validHex(val)) return 'colors';
        }

        for (const panel of form.querySelectorAll('[data-branding-tab-panel]')) {
            const tabName = panel.dataset.brandingTabPanel;
            if (!tabName) continue;
            if (panel.querySelector('[aria-invalid="true"], :invalid, .text-destructive, [data-field-error]')) {
                return tabName;
            }
        }
        return 'identity';
    }

    function syncColorSwatchStates() {
        const form = document.getElementById('realm-branding-form');
        if (!form) return;
        COLOR_INPUT_IDS.forEach(id => {
            const input = document.getElementById(id);
            const wrap = form.querySelector(`[data-color-swatch-for="${id}"]`);
            if (!input || !wrap) return;
            wrap.dataset.empty = input.value.trim() === '' ? 'true' : 'false';
        });
    }

    function updatePreview() {
        const root = document.getElementById('branding-preview-root');
        const state = getState();
        if (!root || !state) return;

        const surface = root.querySelector('[data-preview-surface]');
        if (!surface) return;

        const isDark = state.theme === 'dark';
        // Isolate preview strictly via data-preview-theme attribute (never rely on html.dark)
        surface.setAttribute('data-preview-theme', isDark ? 'dark' : 'light');

        // Update Light / Dark theme toggle buttons
        root.querySelectorAll('[data-preview-theme-btn]').forEach(btn => {
            const active = btn.dataset.previewThemeBtn === state.theme;
            btn.dataset.active = active ? 'true' : 'false';
            btn.setAttribute('aria-pressed', active ? 'true' : 'false');
        });

        // Update screen tabs, panels, subtitles, and address bar
        root.querySelectorAll('[data-preview-screen]').forEach(btn => {
            const active = btn.dataset.previewScreen === state.screen;
            btn.dataset.active = active ? 'true' : 'false';
            btn.setAttribute('aria-selected', active ? 'true' : 'false');
        });
        root.querySelectorAll('[data-preview-panel]').forEach(panel => {
            panel.classList.toggle('hidden', panel.dataset.previewPanel !== state.screen);
        });
        ['login', 'consent', 'device'].forEach(name => {
            const sub = root.querySelector(`[data-preview-subtitle-${name}]`);
            if (sub) sub.classList.toggle('hidden', state.screen !== name);
        });

        const realmName = root.dataset.realmName || 'master';
        const addressEl = root.querySelector('[data-preview-address]');
        if (addressEl) {
            const suffix = SCREEN_PATH_MAP[state.screen] || SCREEN_PATH_MAP.login;
            addressEl.textContent = `/realms/${realmName}${suffix}`;
        }

        // Brand display name & browser tab title
        const displayName = fieldValue('branding-display-name');
        const fallbackAppName = root.dataset.defaultAppName || 'Warden';
        const resolvedBrandName = displayName || fallbackAppName;
        const brandNameEl = root.querySelector('[data-preview-brand-name]');
        if (brandNameEl) brandNameEl.textContent = resolvedBrandName;
        const tabTitleEl = root.querySelector('[data-preview-tab-title]');
        if (tabTitleEl) tabTitleEl.textContent = resolvedBrandName;

        // Logo (light/dark aware; dark mode falls back to light logo)
        const lightLogo = fieldValue('branding-logo-url');
        const darkLogo = fieldValue('branding-logo-dark-url');
        const safeLogoUrl = toSafePreviewAssetUrl(isDark ? (darkLogo || lightLogo) : (lightLogo || darkLogo));
        const logoImg = root.querySelector('img[data-preview-logo]');
        const defaultLogo = root.querySelector('[data-preview-default-logo]');
        applySafePreviewImage(logoImg, defaultLogo, safeLogoUrl, resolvedBrandName);

        // Browser tab favicon (falls back to logo, then default icon)
        const safeFaviconUrl = toSafePreviewAssetUrl(fieldValue('branding-favicon-url')) || safeLogoUrl;
        const faviconImg = root.querySelector('img[data-preview-favicon]');
        const defaultFavicon = root.querySelector('[data-preview-default-favicon]');
        applySafePreviewImage(faviconImg, defaultFavicon, safeFaviconUrl, null);

        // CSS variables scoped strictly to the preview surface
        const primary = isDark ? validHex(fieldValue('branding-primary-dark')) : validHex(fieldValue('branding-primary-light'));
        const pageBg = isDark ? validHex(fieldValue('branding-page-bg-dark')) : validHex(fieldValue('branding-page-bg-light'));
        const cardBg = isDark ? validHex(fieldValue('branding-card-bg-dark')) : validHex(fieldValue('branding-card-bg-light'));
        const radiusKey = selectedRadius();
        const radiusCss = RADIUS_MAP[radiusKey] || null;

        setOrRemoveVar(surface, '--primary', primary);
        setOrRemoveVar(surface, '--primary-foreground', primary ? computePrimaryForeground(primary) : null);
        setOrRemoveVar(surface, '--background', pageBg);
        setOrRemoveVar(surface, '--card', cardBg);
        setOrRemoveVar(surface, '--radius', radiusCss);

        // Footer text (escaped via textContent) and Support · Privacy · Terms links
        const footerText = fieldValue('branding-footer-text');
        const supportUrl = fieldValue('branding-support-url');
        const privacyUrl = fieldValue('branding-privacy-url');
        const termsUrl = fieldValue('branding-terms-url');
        const hasSupport = Boolean(supportUrl);
        const hasPrivacy = Boolean(privacyUrl);
        const hasTerms = Boolean(termsUrl);
        const hasLinks = hasSupport || hasPrivacy || hasTerms;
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
        toggleEl(root.querySelector('[data-preview-link-support]'), hasSupport);
        toggleEl(root.querySelector('[data-preview-sep-1]'), hasSupport && (hasPrivacy || hasTerms));
        toggleEl(root.querySelector('[data-preview-link-privacy]'), hasPrivacy);
        toggleEl(root.querySelector('[data-preview-sep-2]'), hasPrivacy && hasTerms);
        toggleEl(root.querySelector('[data-preview-link-terms]'), hasTerms);
    }

    function applySafePreviewImage(imgEl, defaultEl, safeUrl, altText) {
        if (!(imgEl instanceof HTMLImageElement) || !defaultEl) {
            return;
        }
        if (safeUrl && (safeUrl.startsWith('https://') || (safeUrl.startsWith('/') && !safeUrl.startsWith('//')))) {
            if (imgEl.getAttribute('src') !== safeUrl) {
                imgEl.setAttribute('src', safeUrl);
            }
            if (altText !== null) {
                imgEl.setAttribute('alt', altText);
            }
            setVisible(imgEl, true);
            setVisible(defaultEl, false);
        } else {
            imgEl.removeAttribute('src');
            setVisible(imgEl, false);
            setVisible(defaultEl, true);
        }
    }

    function setOrRemoveVar(el, name, value) {
        if (value) {
            el.style.setProperty(name, value);
        } else {
            el.style.removeProperty(name);
        }
    }

    function setVisible(el, show) {
        if (!el) return;
        el.classList.toggle('hidden', !show);
        el.hidden = !show;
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
                    setVisible(logoImg, false);
                    setVisible(defaultLogo, true);
                });
            }
            const faviconImg = root.querySelector('[data-preview-favicon]');
            const defaultFavicon = root.querySelector('[data-preview-default-favicon]');
            if (faviconImg && defaultFavicon) {
                faviconImg.addEventListener('error', function () {
                    setVisible(faviconImg, false);
                    setVisible(defaultFavicon, true);
                });
            }
            root.addEventListener('click', function (e) {
                const themeBtn = e.target?.closest?.('[data-preview-theme-btn]');
                if (themeBtn) {
                    const state = getState();
                    if (state) {
                        state.theme = themeBtn.dataset.previewThemeBtn;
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
                } else if (target.id && COLOR_INPUT_IDS.includes(target.id) && validHex(target.value)) {
                    const picker = form.querySelector(`[data-color-picker-for="${target.id}"]`);
                    if (picker) picker.value = target.value.toLowerCase();
                }
                syncColorSwatchStates();
                updatePreview();
            });
            form.addEventListener('change', function () {
                syncColorSwatchStates();
                updatePreview();
            });
            form.addEventListener('click', function (e) {
                const tabBtn = e.target?.closest?.('[data-branding-tab]');
                if (tabBtn) {
                    setEditorTab(tabBtn.dataset.brandingTab);
                    return;
                }
                const clearBtn = e.target?.closest?.('[data-color-clear]');
                if (!clearBtn) return;
                const inputId = clearBtn.dataset.colorClear;
                if (!inputId || !COLOR_INPUT_IDS.includes(inputId)) return;
                const hexInput = document.getElementById(inputId);
                if (hexInput) hexInput.value = '';
                const picker = form.querySelector(`[data-color-picker-for="${inputId}"]`);
                if (picker && clearBtn.dataset.defaultPicker) {
                    picker.value = clearBtn.dataset.defaultPicker;
                }
                syncColorSwatchStates();
                updatePreview();
            });
        }
    }

    function init() {
        bindEvents();
        const state = getState();
        const invalidTab = detectInvalidTab();
        if (invalidTab) {
            setEditorTab(invalidTab);
        } else if (state && state.editorTab) {
            setEditorTab(state.editorTab);
        } else {
            setEditorTab('identity');
        }
        syncColorSwatchStates();
        updatePreview();
    }

    window.wardenBrandingPreview = {
        init: init,
        toSafePreviewAssetUrl: toSafePreviewAssetUrl
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
