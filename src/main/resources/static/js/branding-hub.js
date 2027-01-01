(() => {
    const HEX_PATTERN = /^#[0-9a-fA-F]{6}$/;
    const SAFE_FONT_PATH_PATTERN = /^\/fonts\/[a-z0-9-]+\.woff2$/;

    const LATIN_UNICODE_RANGE =
        'U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, '
        + 'U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, '
        + 'U+2212, U+2215, U+FEFF, U+FFFD';

    const LATIN_EXT_UNICODE_RANGE =
        'U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, '
        + 'U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, '
        + 'U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF';

    const WIDGET_SHADOW_CSS =
        '0 10px 25px -5px rgb(0 0 0 / 0.14), 0 4px 10px -6px rgb(0 0 0 / 0.10)';

    const loadedFontFamilies = new Set(['GEIST']);

    function parseJsonSafe(raw, fallback) {
        if (!raw) return fallback;
        try {
            const parsed = JSON.parse(raw);
            return parsed != null ? parsed : fallback;
        } catch (_) {
            return fallback;
        }
    }

    function validHex(value) {
        if (typeof value !== 'string') return null;
        const trimmed = value.trim();
        return HEX_PATTERN.test(trimmed) ? trimmed.toLowerCase() : null;
    }

    function linearizeChannel(channel) {
        return channel <= 0.04045
            ? channel / 12.92
            : Math.pow((channel + 0.055) / 1.055, 2.4);
    }

    function relativeLuminance(hex) {
        const normalized = validHex(hex);
        if (!normalized) return 0;
        const r = parseInt(normalized.slice(1, 3), 16) / 255;
        const g = parseInt(normalized.slice(3, 5), 16) / 255;
        const b = parseInt(normalized.slice(5, 7), 16) / 255;
        return 0.2126 * linearizeChannel(r)
            + 0.7152 * linearizeChannel(g)
            + 0.0722 * linearizeChannel(b);
    }

    const DARK_REF_LUMINANCE = relativeLuminance('#0a0a0a');

    function computePrimaryForeground(hex) {
        const bgLum = relativeLuminance(hex);
        const contrastWithWhite = (1.0 + 0.05) / (bgLum + 0.05);
        const contrastWithDark = (Math.max(bgLum, DARK_REF_LUMINANCE) + 0.05)
            / (Math.min(bgLum, DARK_REF_LUMINANCE) + 0.05);
        return contrastWithWhite >= contrastWithDark ? '#ffffff' : '#0a0a0a';
    }

    function isLightSurface(hex) {
        return computePrimaryForeground(hex) === '#0a0a0a';
    }

    function contrastRatio(hex1, hex2) {
        const l1 = relativeLuminance(hex1);
        const l2 = relativeLuminance(hex2);
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    function resolveShapeRadius(style, radiusPx) {
        if (style === 'SHARP') return '0px';
        if (style === 'PILL') return '9999px';
        return `${radiusPx}px`;
    }

    function toSafeHttpsUrl(url) {
        if (typeof url !== 'string') return null;
        const trimmed = url.trim();
        if (!trimmed || /[\x00-\x1f\x7f\s\\<>'"`()]/.test(trimmed)) return null;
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

    function toSafeAssetUrl(url) {
        if (typeof url !== 'string') return null;
        const trimmed = url.trim();
        if (!trimmed || /[\x00-\x1f\x7f\s\\<>'"`()]/.test(trimmed)) return null;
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
        return toSafeHttpsUrl(trimmed);
    }

    function loadFontOnDemand(fontMeta) {
        if (!fontMeta || !fontMeta.selfHosted || loadedFontFamilies.has(fontMeta.name)) {
            return;
        }
        if (typeof window.FontFace !== 'function' || !document.fonts) {
            return;
        }
        loadedFontFamilies.add(fontMeta.name);
        const weight = fontMeta.fontWeightRange || '100 900';

        const addFace = (fontPath, unicodeRange) => {
            if (typeof fontPath !== 'string' || !SAFE_FONT_PATH_PATTERN.test(fontPath)) {
                return;
            }
            const descriptors = { weight, style: 'normal', display: 'swap' };
            if (unicodeRange) descriptors.unicodeRange = unicodeRange;
            try {
                const face = new FontFace(fontMeta.displayName, `url('${fontPath}') format('woff2')`, descriptors);
                document.fonts.add(face);
                face.load().catch(() => {});
            } catch (_) {
                // Ignore unsupported FontFace descriptor errors
            }
        };

        if (fontMeta.latinExtFontPath) {
            addFace(fontMeta.latinExtFontPath, LATIN_EXT_UNICODE_RANGE);
            addFace(fontMeta.latinFontPath, LATIN_UNICODE_RANGE);
        } else if (fontMeta.latinFontPath) {
            addFace(fontMeta.latinFontPath, null);
        }
    }

    function applySafeLogoImage(imgEl, defaultEl, rawUrl, altText) {
        if (!(imgEl instanceof HTMLImageElement) || !defaultEl) {
            return;
        }
        const safeUrl = toSafeAssetUrl(rawUrl);
        if (safeUrl && (safeUrl.startsWith('https://') || (safeUrl.startsWith('/') && !safeUrl.startsWith('//')))) {
            if (imgEl.dataset.safeLogoUrl === safeUrl) {
                imgEl.alt = altText || '';
                const failed = imgEl.dataset.loadFailed === 'true';
                imgEl.hidden = failed;
                defaultEl.hidden = !failed;
                return;
            }
            const nextImg = document.createElement('img');
            nextImg.dataset.hubLogoImg = '';
            nextImg.dataset.safeLogoUrl = safeUrl;
            nextImg.className = imgEl.className;
            nextImg.alt = altText || '';
            nextImg.hidden = false;
            nextImg.addEventListener('error', () => {
                nextImg.dataset.loadFailed = 'true';
                nextImg.hidden = true;
                defaultEl.hidden = false;
            });
            imgEl.replaceWith(nextImg);
            nextImg.src = safeUrl;
            defaultEl.hidden = true;
        } else {
            imgEl.removeAttribute('src');
            delete imgEl.dataset.safeLogoUrl;
            delete imgEl.dataset.loadFailed;
            imgEl.hidden = true;
            defaultEl.hidden = false;
        }
    }

    function initHub() {
        const form = document.getElementById('realm-branding-form');
        const stage = document.querySelector('[data-hub-preview-stage]');
        if (!form || !stage) return;

        const theme = parseJsonSafe(stage.dataset.initialTheme, null);
        const fonts = parseJsonSafe(stage.dataset.fonts, []);
        const fontMap = new Map(fonts.map((f) => [f.name, f]));
        const fallbackName = stage.dataset.realmFallbackName || 'Warden';

        const displayNameInput = document.getElementById('branding-display-name');
        const logoUrlInput = document.getElementById('branding-logo-url');
        const primaryHexInput = document.getElementById('branding-primary-color');
        const primaryPicker = form.querySelector('[data-hub-color-picker="primaryColor"]');
        const pageBgHexInput = document.getElementById('branding-page-background');
        const pageBgPicker = form.querySelector('[data-hub-color-picker="pageBackground"]');

        const brandRow = stage.querySelector('[data-hub-brand-row]');
        const logoDefault = stage.querySelector('[data-hub-logo-default]');
        const brandNameEl = stage.querySelector('[data-hub-brand-name]');
        const cardHeadingEl = stage.querySelector('[data-hub-card-heading]');

        function applyBaseThemeTokens() {
            if (!theme || !theme.colors) return;
            const c = theme.colors;
            const f = theme.fonts || {};
            const b = theme.borders || {};
            const w = theme.widget || {};
            const p = theme.page || {};

            const fontMeta = fontMap.get(f.fontFamily) || fontMap.get('GEIST');
            if (fontMeta) loadFontOnDemand(fontMeta);

            const pageBg = validHex(p.backgroundColor) || validHex(c.pageBackground) || '#09090b';
            const widgetBg = validHex(c.widgetBackground) || '#18181b';
            const bodyText = validHex(c.bodyText) || '#a1a1aa';
            const pageIsLight = isLightSurface(pageBg);
            const widgetIsLight = isLightSurface(widgetBg);
            const widgetMuted = contrastRatio(widgetBg, bodyText) >= 4.5
                ? bodyText
                : (widgetIsLight ? '#52525b' : '#a1a1aa');
            const widgetBorder = validHex(c.widgetBorder) || (widgetIsLight ? '#e4e4e7' : '#27272a');
            const inputLabel = validHex(c.inputLabelsAndPlaceholders) || (widgetIsLight ? '#52525b' : '#a1a1aa');
            const iconColor = validHex(c.icons) || (widgetIsLight ? '#52525b' : '#a1a1aa');
            const errorColor = validHex(c.error) || (widgetIsLight ? '#d03c38' : '#f87171');
            const successColor = validHex(c.success) || (widgetIsLight ? '#13a688' : '#34d399');
            const safeBgImage = toSafeHttpsUrl(p.backgroundImageUrl);

            const props = {
                '--wb-color-scheme': widgetIsLight ? 'light' : 'dark',
                '--wb-primary': validHex(c.primaryButton) || '#fafafa',
                '--wb-primary-label': validHex(c.primaryButtonLabel) || '#09090b',
                '--wb-secondary-border': validHex(c.secondaryButtonBorder) || '#27272a',
                '--wb-secondary-label': validHex(c.secondaryButtonLabel) || '#fafafa',
                '--wb-focus': validHex(c.baseFocusColor) || '#a1a1aa',
                '--wb-hover': validHex(c.baseHoverColor) || '#27272a',
                '--wb-link': validHex(c.linksColor) || '#e4e4e7',
                '--wb-header-text': validHex(c.headerText) || '#fafafa',
                '--wb-body-text': bodyText,
                '--wb-widget-bg': widgetBg,
                '--wb-input-bg': validHex(c.inputBackground) || '#09090b',
                '--wb-input-border': validHex(c.inputBorder) || '#27272a',
                '--wb-input-text': validHex(c.inputText) || '#fafafa',
                '--wb-input-label': inputLabel,
                '--wb-icon': iconColor,
                '--wb-error': errorColor,
                '--wb-success': successColor,
                '--wb-readonly-bg': validHex(c.readOnlyBackground) || '#27272a',
                '--wb-page-bg': pageBg,
                '--wb-page-foreground': pageIsLight ? '#09090b' : '#fafafa',
                '--wb-page-muted': pageIsLight ? '#52525b' : '#a1a1aa',
                '--wb-widget-muted': widgetMuted,
                '--wb-widget-border': widgetBorder,
                '--wb-divider': widgetBorder,
                '--wb-page-bg-image': safeBgImage ? `url("${safeBgImage}")` : 'none',
                '--wb-font-family': fontMeta ? fontMeta.cssFamily : 'inherit',
                '--wb-btn-border-width': `${Number(b.buttonBorderWeightPx ?? 1)}px`,
                '--wb-btn-radius': resolveShapeRadius(b.buttonsStyle || 'ROUNDED', Number(b.buttonBorderRadiusPx ?? 6)),
                '--wb-input-border-width': `${Number(b.inputBorderWeightPx ?? 1)}px`,
                '--wb-input-radius': resolveShapeRadius(b.inputsStyle || 'ROUNDED', Number(b.inputBorderRadiusPx ?? 6)),
                '--wb-widget-radius': `${Number(b.widgetCornerRadiusPx ?? 12)}px`,
                '--wb-widget-border-width': `${Number(b.widgetBorderWeightPx ?? 1)}px`,
                '--wb-widget-shadow': b.showWidgetShadow !== false ? WIDGET_SHADOW_CSS : 'none'
            };

            Object.entries(props).forEach(([prop, val]) => {
                stage.style.setProperty(prop, val);
            });

            if (typeof p.pageLayout === 'string') {
                stage.setAttribute('data-page-layout', p.pageLayout.toLowerCase());
            }
            if (typeof w.logoPosition === 'string') {
                stage.setAttribute('data-logo-position', w.logoPosition.toLowerCase());
                if (brandRow) {
                    brandRow.hidden = w.logoPosition.toUpperCase() === 'NONE';
                }
            }
            if (typeof w.headerTextAlignment === 'string') {
                stage.setAttribute('data-header-align', w.headerTextAlignment.toLowerCase());
            }
        }

        function updateLiveQuickPreview() {
            const nameVal = displayNameInput ? displayNameInput.value.trim() : '';
            const effectiveName = nameVal || fallbackName;
            if (brandNameEl) brandNameEl.textContent = effectiveName;
            if (cardHeadingEl) cardHeadingEl.textContent = effectiveName;

            const logoVal = logoUrlInput ? logoUrlInput.value.trim() : '';
            const currentLogoImg = stage.querySelector('img[data-hub-logo-img]');
            applySafeLogoImage(currentLogoImg, logoDefault, logoVal, effectiveName);

            const primaryHex = primaryHexInput ? validHex(primaryHexInput.value) : null;
            if (primaryHex) {
                stage.style.setProperty('--wb-primary', primaryHex);
                stage.style.setProperty('--wb-primary-label', computePrimaryForeground(primaryHex));
            }

            const pageBgHex = pageBgHexInput ? validHex(pageBgHexInput.value) : null;
            if (pageBgHex) {
                const light = isLightSurface(pageBgHex);
                stage.style.setProperty('--wb-page-bg', pageBgHex);
                stage.style.setProperty('--wb-page-foreground', light ? '#09090b' : '#fafafa');
                stage.style.setProperty('--wb-page-muted', light ? '#52525b' : '#a1a1aa');
            }
        }

        if (form.dataset.hubBound !== 'true') {
            form.dataset.hubBound = 'true';

            form.addEventListener('input', (e) => {
                const target = e.target;
                if (!target) return;

                if (target === primaryPicker && primaryHexInput) {
                    primaryHexInput.value = target.value.toLowerCase();
                } else if (target === primaryHexInput && primaryPicker) {
                    const hex = validHex(target.value);
                    if (hex) primaryPicker.value = hex;
                } else if (target === pageBgPicker && pageBgHexInput) {
                    pageBgHexInput.value = target.value.toLowerCase();
                } else if (target === pageBgHexInput && pageBgPicker) {
                    const hex = validHex(target.value);
                    if (hex) pageBgPicker.value = hex;
                }

                updateLiveQuickPreview();
            });
        }

        applyBaseThemeTokens();
        updateLiveQuickPreview();
    }

    window.wardenBrandingHub = {
        init: initHub
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initHub);
    } else {
        initHub();
    }

    document.addEventListener('htmx:afterSwap', initHub);
})();
