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

    const SCREEN_IDS = [
        'login',
        'signup',
        'mfa',
        'passkey',
        'passwordless',
        'forgot-password',
        'consent',
        'device-code'
    ];

    const NUMBER_BOUNDS = {
        'fonts.referenceTextSizePx': [12, 20, 16],
        'fonts.titleSizePct': [100, 250, 150],
        'fonts.subtitleSizePct': [75, 150, 88],
        'fonts.bodySizePct': [75, 130, 88],
        'fonts.buttonsSizePct': [75, 130, 88],
        'fonts.inputLabelsSizePct': [75, 130, 88],
        'fonts.linksSizePct': [75, 130, 88],
        'borders.buttonBorderWeightPx': [0, 4, 1],
        'borders.buttonBorderRadiusPx': [0, 32, 6],
        'borders.inputBorderWeightPx': [0, 4, 1],
        'borders.inputBorderRadiusPx': [0, 32, 6],
        'borders.widgetCornerRadiusPx': [0, 32, 12],
        'borders.widgetBorderWeightPx': [0, 4, 1],
        'widget.logoHeightPx': [20, 120, 48]
    };

    const loadedFontFamilies = new Set(['GEIST']);

    function deepClone(obj) {
        return JSON.parse(JSON.stringify(obj));
    }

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

    function clampInt(value, min, max, fallback) {
        const parsed = typeof value === 'number' ? value : parseInt(String(value ?? ''), 10);
        if (!Number.isFinite(parsed)) return fallback;
        return Math.max(min, Math.min(max, Math.round(parsed)));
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

    function scaledPx(basePx, pct) {
        const px = (basePx * pct) / 100;
        if (Math.abs(px - Math.round(px)) < 0.005) {
            return `${Math.round(px)}px`;
        }
        const formatted = px.toFixed(2).replace(/0$/, '');
        return `${formatted}px`;
    }

    function resolveShapeRadius(style, radiusPx) {
        if (style === 'SHARP') return '0px';
        if (style === 'PILL') return '9999px';
        return `${radiusPx}px`;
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

    function contrastRatio(hex1, hex2) {
        const l1 = relativeLuminance(hex1);
        const l2 = relativeLuminance(hex2);
        const lighter = Math.max(l1, l2);
        const darker = Math.min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
    }

    const DARK_REF_LUMINANCE = relativeLuminance('#0a0a0a');

    function isLightSurface(hex) {
        const bgLum = relativeLuminance(hex);
        const contrastWithWhite = (1.0 + 0.05) / (bgLum + 0.05);
        const contrastWithDark = (Math.max(bgLum, DARK_REF_LUMINANCE) + 0.05)
            / (Math.min(bgLum, DARK_REF_LUMINANCE) + 0.05);
        return contrastWithDark > contrastWithWhite;
    }

    function normalizeThemeState(raw) {
        const c = (raw && raw.colors) || {};
        const f = (raw && raw.fonts) || {};
        const b = (raw && raw.borders) || {};
        const w = (raw && raw.widget) || {};
        const p = (raw && raw.page) || {};
        const pageBg = validHex(p.backgroundColor) || validHex(c.pageBackground) || '#09090b';
        const widgetBg = validHex(c.widgetBackground) || '#18181b';
        const widgetIsLight = isLightSurface(widgetBg);

        return {
            colors: {
                primaryButton: validHex(c.primaryButton) || '#fafafa',
                primaryButtonLabel: validHex(c.primaryButtonLabel) || '#09090b',
                secondaryButtonBorder: validHex(c.secondaryButtonBorder) || '#27272a',
                secondaryButtonLabel: validHex(c.secondaryButtonLabel) || '#fafafa',
                baseFocusColor: validHex(c.baseFocusColor) || '#a1a1aa',
                baseHoverColor: validHex(c.baseHoverColor) || '#27272a',
                linksColor: validHex(c.linksColor) || '#e4e4e7',
                headerText: validHex(c.headerText) || '#fafafa',
                bodyText: validHex(c.bodyText) || '#a1a1aa',
                widgetBackground: widgetBg,
                inputBackground: validHex(c.inputBackground) || '#09090b',
                inputBorder: validHex(c.inputBorder) || '#27272a',
                inputText: validHex(c.inputText) || '#fafafa',
                readOnlyBackground: validHex(c.readOnlyBackground) || '#27272a',
                pageBackground: pageBg,
                widgetBorder: validHex(c.widgetBorder) || (widgetIsLight ? '#e4e4e7' : '#27272a'),
                inputLabelsAndPlaceholders: validHex(c.inputLabelsAndPlaceholders) || (widgetIsLight ? '#52525b' : '#a1a1aa'),
                icons: validHex(c.icons) || (widgetIsLight ? '#52525b' : '#a1a1aa'),
                error: validHex(c.error) || (widgetIsLight ? '#d03c38' : '#f87171'),
                success: validHex(c.success) || (widgetIsLight ? '#13a688' : '#34d399')
            },
            fonts: {
                fontFamily: typeof f.fontFamily === 'string' && f.fontFamily ? f.fontFamily : 'GEIST',
                referenceTextSizePx: clampInt(f.referenceTextSizePx, 12, 20, 16),
                titleSizePct: clampInt(f.titleSizePct, 100, 250, 150),
                titleBold: f.titleBold !== undefined ? Boolean(f.titleBold) : true,
                subtitleSizePct: clampInt(f.subtitleSizePct, 75, 150, 88),
                subtitleBold: Boolean(f.subtitleBold),
                bodySizePct: clampInt(f.bodySizePct, 75, 130, 88),
                bodyBold: Boolean(f.bodyBold),
                buttonsSizePct: clampInt(f.buttonsSizePct, 75, 130, 88),
                buttonsBold: f.buttonsBold !== undefined ? Boolean(f.buttonsBold) : true,
                inputLabelsSizePct: clampInt(f.inputLabelsSizePct, 75, 130, 88),
                inputLabelsBold: Boolean(f.inputLabelsBold),
                linksSizePct: clampInt(f.linksSizePct, 75, 130, 88),
                linksBold: f.linksBold !== undefined ? Boolean(f.linksBold) : true,
                linksStyle: f.linksStyle === 'UNDERLINED' ? 'UNDERLINED' : 'NORMAL'
            },
            borders: {
                buttonBorderWeightPx: clampInt(b.buttonBorderWeightPx, 0, 4, 1),
                buttonsStyle: ['SHARP', 'ROUNDED', 'PILL'].includes(b.buttonsStyle) ? b.buttonsStyle : 'ROUNDED',
                buttonBorderRadiusPx: clampInt(b.buttonBorderRadiusPx, 0, 32, 6),
                inputBorderWeightPx: clampInt(b.inputBorderWeightPx, 0, 4, 1),
                inputsStyle: ['SHARP', 'ROUNDED', 'PILL'].includes(b.inputsStyle) ? b.inputsStyle : 'ROUNDED',
                inputBorderRadiusPx: clampInt(b.inputBorderRadiusPx, 0, 32, 6),
                widgetCornerRadiusPx: clampInt(b.widgetCornerRadiusPx, 0, 32, 12),
                widgetBorderWeightPx: clampInt(b.widgetBorderWeightPx, 0, 4, 1),
                showWidgetShadow: b.showWidgetShadow !== undefined ? Boolean(b.showWidgetShadow) : true
            },
            widget: {
                logoPosition: ['LEFT', 'CENTER', 'RIGHT', 'NONE'].includes(w.logoPosition) ? w.logoPosition : 'CENTER',
                logoUrl: typeof w.logoUrl === 'string' ? w.logoUrl.trim() : '',
                logoHeightPx: clampInt(w.logoHeightPx, 20, 120, 48),
                headerTextAlignment: ['LEFT', 'CENTER', 'RIGHT'].includes(w.headerTextAlignment) ? w.headerTextAlignment : 'CENTER',
                socialButtonsLayout: w.socialButtonsLayout === 'TOP' ? 'TOP' : 'BOTTOM',
                captchaWidgetTheme: ['AUTO', 'LIGHT', 'DARK'].includes(w.captchaWidgetTheme) ? w.captchaWidgetTheme : 'AUTO'
            },
            page: {
                faviconUrl: typeof p.faviconUrl === 'string' ? p.faviconUrl.trim() : '',
                pageLayout: ['LEFT', 'CENTER', 'RIGHT'].includes(p.pageLayout) ? p.pageLayout : 'CENTER',
                backgroundColor: pageBg,
                backgroundImageUrl: typeof p.backgroundImageUrl === 'string' ? p.backgroundImageUrl.trim() : ''
            }
        };
    }

    function toPersistencePayload(state) {
        const clean = deepClone(state);
        clean.widget.logoUrl = clean.widget.logoUrl ? clean.widget.logoUrl.trim() : null;
        clean.page.faviconUrl = clean.page.faviconUrl ? clean.page.faviconUrl.trim() : null;
        clean.page.backgroundImageUrl = clean.page.backgroundImageUrl ? clean.page.backgroundImageUrl.trim() : null;
        clean.page.backgroundColor = clean.colors.pageBackground;
        return clean;
    }

    function normalizeBrandState(raw) {
        const src = raw && typeof raw === 'object' ? raw : {};
        return {
            displayName: typeof src.displayName === 'string' ? src.displayName.trim() : '',
            footerText: typeof src.footerText === 'string' ? src.footerText.trim() : '',
            supportUrl: typeof src.supportUrl === 'string' ? src.supportUrl.trim() : '',
            privacyUrl: typeof src.privacyUrl === 'string' ? src.privacyUrl.trim() : '',
            termsUrl: typeof src.termsUrl === 'string' ? src.termsUrl.trim() : ''
        };
    }

    function getByPath(obj, path) {
        const [section, key] = path.split('.');
        return obj && obj[section] ? obj[section][key] : undefined;
    }

    function setByPath(obj, path, value) {
        const [section, key] = path.split('.');
        if (!obj[section]) obj[section] = {};
        obj[section][key] = value;
    }

    function loadFontOnDemand(fontName, fontMap) {
        const font = fontMap.get(fontName);
        if (!font || !font.selfHosted || loadedFontFamilies.has(font.name)) {
            return;
        }
        if (typeof window.FontFace !== 'function' || !document.fonts) {
            return;
        }
        loadedFontFamilies.add(font.name);
        const weight = font.fontWeightRange || '100 900';

        const addFace = (fontPath, unicodeRange) => {
            if (typeof fontPath !== 'string' || !SAFE_FONT_PATH_PATTERN.test(fontPath)) {
                return;
            }
            const descriptors = { weight, style: 'normal', display: 'swap' };
            if (unicodeRange) {
                descriptors.unicodeRange = unicodeRange;
            }
            try {
                const face = new FontFace(font.displayName, `url('${fontPath}') format('woff2')`, descriptors);
                document.fonts.add(face);
                face.load().catch(() => {
                    // Ignore transient load failures; fallback font stack remains readable
                });
            } catch (_) {
                // Ignore unsupported FontFace descriptor errors
            }
        };

        if (font.latinExtFontPath) {
            addFace(font.latinExtFontPath, LATIN_EXT_UNICODE_RANGE);
            addFace(font.latinFontPath, LATIN_UNICODE_RANGE);
        } else if (font.latinFontPath) {
            addFace(font.latinFontPath, null);
        }
    }

    function applySafeLogoImage(imgEl, defaultEl, rawUrl, altText) {
        if (!(imgEl instanceof HTMLImageElement) || !defaultEl) {
            return;
        }
        const safeUrl = toSafeAssetUrl(rawUrl);
        if (safeUrl && (safeUrl.startsWith('https://') || (safeUrl.startsWith('/') && !safeUrl.startsWith('//')))) {
            if (imgEl.getAttribute('src') !== safeUrl) {
                imgEl.setAttribute('src', safeUrl);
            }
            imgEl.setAttribute('alt', altText || '');
            imgEl.hidden = false;
            defaultEl.hidden = true;
        } else {
            imgEl.removeAttribute('src');
            imgEl.hidden = true;
            defaultEl.hidden = false;
        }
    }

    function updateRangeFill(slider) {
        if (!slider) return;
        const min = Number(slider.min || 0);
        const max = Number(slider.max || 100);
        const val = Number(slider.value || 0);
        const pct = max > min ? ((val - min) / (max - min)) * 100 : 0;
        slider.style.setProperty('--slider-value', `${Math.max(0, Math.min(100, pct))}%`);
    }

    function initStudio() {
        const root = document.getElementById('branding-theme-studio');
        if (!root || root.dataset.studioBound === 'true') return;
        root.dataset.studioBound = 'true';

        const isReadOnly = root.dataset.readOnly === 'true';
        const presets = parseJsonSafe(root.dataset.presets, []);
        const fonts = parseJsonSafe(root.dataset.fonts, []);
        const presetMap = new Map(presets.map((p) => [p.id, p]));
        const fontMap = new Map(fonts.map((f) => [f.name, f]));

        let savedState = normalizeThemeState(parseJsonSafe(root.dataset.initialTheme, {}));
        let currentState = deepClone(savedState);
        let savedBrandState = normalizeBrandState(parseJsonSafe(root.dataset.initialBrand, {}));
        let currentBrandState = deepClone(savedBrandState);
        let activeScreenIndex = 0;
        let isSubmitting = false;

        const fallbackBrandName = root.dataset.realmFallbackDisplayName || root.dataset.realmDisplayName || 'Warden';
        const stage = root.querySelector('[data-studio-stage]');
        const brandRow = root.querySelector('[data-studio-brand-row]');
        const brandNameEl = root.querySelector('[data-studio-brand-name]');
        const brandHeadingEl = root.querySelector('[data-studio-brand-heading]');
        const footerEl = root.querySelector('[data-studio-footer]');
        const footerTextEl = root.querySelector('[data-studio-footer-text]');
        const footerLinksEl = root.querySelector('[data-studio-footer-links]');
        const footerSupportEl = root.querySelector('[data-studio-footer-link="support"]');
        const footerPrivacyEl = root.querySelector('[data-studio-footer-link="privacy"]');
        const footerTermsEl = root.querySelector('[data-studio-footer-link="terms"]');
        const footerSep1El = root.querySelector('[data-studio-footer-sep="1"]');
        const footerSep2El = root.querySelector('[data-studio-footer-sep="2"]');
        const viewportFrame = root.querySelector('[data-studio-viewport-frame]');
        const screenSelect = root.querySelector('[data-studio-screen-select]');
        const screenCounter = root.querySelector('[data-studio-screen-counter]');
        const dirtyIndicator = root.querySelector('[data-studio-dirty-indicator]');
        const dirtyText = root.querySelector('[data-studio-dirty-text]');
        const discardBtn = root.querySelector('[data-studio-discard]');
        const saveBtn = root.querySelector('[data-studio-save]');
        const saveForm = document.getElementById('branding-studio-save-form');
        const jsonInput = root.querySelector('[data-studio-json-input]');
        const logoImg = root.querySelector('img[data-studio-logo-img]');
        const logoDefault = root.querySelector('[data-studio-logo-default]');
        const resetDialog = document.getElementById('studio-reset-dialog');

        if (logoImg && logoDefault) {
            logoImg.addEventListener('error', () => {
                logoImg.hidden = true;
                logoDefault.hidden = false;
            });
        }

        // Populate miniature 2-dot color swatches on each preset button from server JSON
        root.querySelectorAll('[data-studio-preset-id]').forEach((btn) => {
            const preset = presetMap.get(btn.dataset.studioPresetId);
            if (!preset || !preset.themeConfig || !preset.themeConfig.colors) return;
            const bgDot = btn.querySelector('[data-preset-dot="bg"]');
            const primaryDot = btn.querySelector('[data-preset-dot="primary"]');
            const bgColor = validHex(preset.themeConfig.colors.pageBackground) || '#09090b';
            const primaryColor = validHex(preset.themeConfig.colors.primaryButton) || '#fafafa';
            if (bgDot) bgDot.style.setProperty('--preset-dot-color', bgColor);
            if (primaryDot) primaryDot.style.setProperty('--preset-dot-color', primaryColor);
        });

        function effectiveBrandDisplayName() {
            return currentBrandState.displayName || fallbackBrandName;
        }

        function isDirty() {
            return JSON.stringify(toPersistencePayload(currentState))
                    !== JSON.stringify(toPersistencePayload(savedState))
                || JSON.stringify(currentBrandState)
                    !== JSON.stringify(savedBrandState);
        }

        function matchesPreset(preset) {
            if (!preset || !preset.themeConfig) return false;
            const normalizedPreset = normalizeThemeState(preset.themeConfig);
            const a = toPersistencePayload(currentState);
            const b = toPersistencePayload(normalizedPreset);
            return JSON.stringify(a.colors) === JSON.stringify(b.colors)
                && JSON.stringify(a.fonts) === JSON.stringify(b.fonts)
                && JSON.stringify(a.borders) === JSON.stringify(b.borders)
                && a.widget.logoPosition === b.widget.logoPosition
                && a.widget.logoHeightPx === b.widget.logoHeightPx
                && a.widget.headerTextAlignment === b.widget.headerTextAlignment
                && a.widget.socialButtonsLayout === b.widget.socialButtonsLayout
                && a.widget.captchaWidgetTheme === b.widget.captchaWidgetTheme
                && a.page.pageLayout === b.page.pageLayout
                && a.page.backgroundColor === b.page.backgroundColor
                && (a.page.backgroundImageUrl || null) === (b.page.backgroundImageUrl || null);
        }

        function updateDirtyUi() {
            const dirty = isDirty();
            if (dirtyIndicator) {
                dirtyIndicator.dataset.dirty = dirty ? 'true' : 'false';
            }
            if (dirtyText && !isSubmitting) {
                dirtyText.textContent = dirty
                    ? (root.dataset.msgUnsaved || 'Unsaved changes')
                    : (root.dataset.msgLive || 'All changes are live');
            }
            if (discardBtn) {
                discardBtn.disabled = isReadOnly || isSubmitting || !dirty;
            }
            if (saveBtn) {
                saveBtn.disabled = isReadOnly || isSubmitting || !dirty;
            }
            if (jsonInput) {
                jsonInput.value = JSON.stringify(toPersistencePayload(currentState));
            }
            root.querySelectorAll('[data-studio-brand-hidden]').forEach((hiddenInput) => {
                const key = hiddenInput.dataset.studioBrandHidden;
                if (key && Object.prototype.hasOwnProperty.call(currentBrandState, key)) {
                    hiddenInput.value = currentBrandState[key] || '';
                }
            });
            root.querySelectorAll('[data-studio-preset-id]').forEach((btn) => {
                const preset = presetMap.get(btn.dataset.studioPresetId);
                btn.setAttribute('aria-pressed', matchesPreset(preset) ? 'true' : 'false');
            });
        }

        function applyThemeToStage() {
            if (!stage) return;
            const c = currentState.colors;
            const f = currentState.fonts;
            const b = currentState.borders;
            const w = currentState.widget;
            const p = currentState.page;

            const fontMeta = fontMap.get(f.fontFamily) || fontMap.get('GEIST');
            if (fontMeta) {
                loadFontOnDemand(fontMeta.name, fontMap);
            }

            const basePx = f.referenceTextSizePx;
            const pageIsLight = isLightSurface(c.pageBackground);
            const widgetIsLight = isLightSurface(c.widgetBackground);
            const pageForeground = pageIsLight ? '#09090b' : '#fafafa';
            const pageMuted = pageIsLight ? '#52525b' : '#a1a1aa';
            const widgetMuted = contrastRatio(c.widgetBackground, c.bodyText) >= 4.5
                ? c.bodyText
                : (widgetIsLight ? '#52525b' : '#a1a1aa');
            const widgetBorder = validHex(c.widgetBorder) || (widgetIsLight ? '#e4e4e7' : '#27272a');
            const inputLabel = validHex(c.inputLabelsAndPlaceholders) || (widgetIsLight ? '#52525b' : '#a1a1aa');
            const iconColor = validHex(c.icons) || (widgetIsLight ? '#52525b' : '#a1a1aa');
            const errorColor = validHex(c.error) || (widgetIsLight ? '#d03c38' : '#f87171');
            const successColor = validHex(c.success) || (widgetIsLight ? '#13a688' : '#34d399');
            const divider = widgetBorder;

            const props = {
                '--wb-color-scheme': widgetIsLight ? 'light' : 'dark',
                '--wb-primary': c.primaryButton,
                '--wb-primary-label': c.primaryButtonLabel,
                '--wb-secondary-border': c.secondaryButtonBorder,
                '--wb-secondary-label': c.secondaryButtonLabel,
                '--wb-focus': c.baseFocusColor,
                '--wb-hover': c.baseHoverColor,
                '--wb-link': c.linksColor,
                '--wb-header-text': c.headerText,
                '--wb-body-text': c.bodyText,
                '--wb-widget-bg': c.widgetBackground,
                '--wb-input-bg': c.inputBackground,
                '--wb-input-border': c.inputBorder,
                '--wb-input-text': c.inputText,
                '--wb-input-label': inputLabel,
                '--wb-icon': iconColor,
                '--wb-error': errorColor,
                '--wb-success': successColor,
                '--wb-readonly-bg': c.readOnlyBackground,
                '--wb-page-bg': c.pageBackground,
                '--wb-page-foreground': pageForeground,
                '--wb-page-muted': pageMuted,
                '--wb-widget-muted': widgetMuted,
                '--wb-widget-border': widgetBorder,
                '--wb-divider': divider,
                '--wb-page-bg-image': toSafeHttpsUrl(p.backgroundImageUrl)
                    ? `url("${toSafeHttpsUrl(p.backgroundImageUrl)}")`
                    : 'none',
                '--wb-font-family': fontMeta ? fontMeta.cssFamily : 'inherit',
                '--wb-font-size-base': `${basePx}px`,
                '--wb-title-size': scaledPx(basePx, f.titleSizePct),
                '--wb-title-weight': f.titleBold ? '600' : '400',
                '--wb-subtitle-size': scaledPx(basePx, f.subtitleSizePct),
                '--wb-subtitle-weight': f.subtitleBold ? '600' : '400',
                '--wb-body-size': scaledPx(basePx, f.bodySizePct),
                '--wb-body-weight': f.bodyBold ? '600' : '400',
                '--wb-btn-size': scaledPx(basePx, f.buttonsSizePct),
                '--wb-btn-weight': f.buttonsBold ? '600' : '500',
                '--wb-label-size': scaledPx(basePx, f.inputLabelsSizePct),
                '--wb-label-weight': f.inputLabelsBold ? '600' : '500',
                '--wb-link-size': scaledPx(basePx, f.linksSizePct),
                '--wb-link-weight': f.linksBold ? '600' : '400',
                '--wb-link-decoration': f.linksStyle === 'UNDERLINED' ? 'underline' : 'none',
                '--wb-btn-border-width': `${b.buttonBorderWeightPx}px`,
                '--wb-btn-radius': resolveShapeRadius(b.buttonsStyle, b.buttonBorderRadiusPx),
                '--wb-input-border-width': `${b.inputBorderWeightPx}px`,
                '--wb-input-radius': resolveShapeRadius(b.inputsStyle, b.inputBorderRadiusPx),
                '--wb-widget-radius': `${b.widgetCornerRadiusPx}px`,
                '--wb-widget-border-width': `${b.widgetBorderWeightPx}px`,
                '--wb-widget-shadow': b.showWidgetShadow ? WIDGET_SHADOW_CSS : 'none',
                '--wb-logo-height': `${w.logoHeightPx}px`
            };

            Object.entries(props).forEach(([prop, val]) => {
                stage.style.setProperty(prop, val);
            });

            stage.setAttribute('data-page-layout', p.pageLayout.toLowerCase());
            stage.setAttribute('data-logo-position', w.logoPosition.toLowerCase());
            stage.setAttribute('data-header-align', w.headerTextAlignment.toLowerCase());
            stage.setAttribute('data-social-layout', w.socialButtonsLayout.toLowerCase());

            if (brandRow) {
                brandRow.hidden = w.logoPosition === 'NONE';
            }

            applySafeLogoImage(logoImg, logoDefault, w.logoUrl, effectiveBrandDisplayName());
        }

        function applyBrandToStage() {
            const displayName = effectiveBrandDisplayName();
            if (brandNameEl) {
                brandNameEl.textContent = displayName;
            }
            if (brandHeadingEl) {
                brandHeadingEl.textContent = displayName;
            }
            if (logoImg instanceof HTMLImageElement) {
                logoImg.setAttribute('alt', displayName);
            }

            const footerText = currentBrandState.footerText;
            const hasSupport = Boolean(currentBrandState.supportUrl);
            const hasPrivacy = Boolean(currentBrandState.privacyUrl);
            const hasTerms = Boolean(currentBrandState.termsUrl);
            const hasLinks = hasSupport || hasPrivacy || hasTerms;
            const hasFooter = Boolean(footerText || hasLinks);

            if (footerEl) {
                footerEl.hidden = !hasFooter;
            }
            if (footerTextEl) {
                footerTextEl.textContent = footerText;
                footerTextEl.hidden = !footerText;
            }
            if (footerLinksEl) {
                footerLinksEl.hidden = !hasLinks;
            }
            if (footerSupportEl) {
                footerSupportEl.hidden = !hasSupport;
            }
            if (footerPrivacyEl) {
                footerPrivacyEl.hidden = !hasPrivacy;
            }
            if (footerTermsEl) {
                footerTermsEl.hidden = !hasTerms;
            }
            if (footerSep1El) {
                footerSep1El.hidden = !(hasSupport && (hasPrivacy || hasTerms));
            }
            if (footerSep2El) {
                footerSep2El.hidden = !(hasPrivacy && hasTerms);
            }
        }

        function syncControlsFromState() {
            // Color fields
            root.querySelectorAll('[data-studio-color-picker]').forEach((picker) => {
                const path = picker.dataset.studioColorPicker;
                const val = validHex(getByPath(currentState, path));
                if (val) picker.value = val;
            });
            root.querySelectorAll('[data-studio-color-hex]').forEach((input) => {
                const path = input.dataset.studioColorHex;
                const val = validHex(getByPath(currentState, path));
                if (val && document.activeElement !== input) {
                    input.value = val;
                }
            });

            // Select fields
            root.querySelectorAll('[data-studio-field]').forEach((field) => {
                const val = getByPath(currentState, field.dataset.studioField);
                if (val !== undefined && val !== null) {
                    field.value = String(val);
                }
            });

            // Range sliders + readouts
            root.querySelectorAll('[data-studio-range]').forEach((slider) => {
                const path = slider.dataset.studioRange;
                const val = getByPath(currentState, path);
                if (val !== undefined && val !== null) {
                    slider.value = String(val);
                    updateRangeFill(slider);
                    const readout = root.querySelector(`[data-studio-readout="${CSS.escape(path)}"]`);
                    if (readout) {
                        readout.textContent = `${val}${slider.dataset.unit || ''}`;
                    }
                }
            });

            // Number inputs
            root.querySelectorAll('[data-studio-number]').forEach((input) => {
                const path = input.dataset.studioNumber;
                const val = getByPath(currentState, path);
                if (val !== undefined && val !== null && document.activeElement !== input) {
                    input.value = String(val);
                }
            });

            // Bold toggles
            root.querySelectorAll('[data-studio-bold]').forEach((btn) => {
                const active = Boolean(getByPath(currentState, btn.dataset.studioBold));
                btn.setAttribute('aria-pressed', active ? 'true' : 'false');
                btn.setAttribute('data-variant', active ? 'primary' : 'outline');
            });

            // Segmented controls
            root.querySelectorAll('[data-studio-segment]').forEach((btn) => {
                const path = btn.dataset.studioSegment;
                const active = String(getByPath(currentState, path)) === btn.dataset.value;
                btn.dataset.active = active ? 'true' : 'false';
                btn.setAttribute('aria-pressed', active ? 'true' : 'false');
            });

            // Checkboxes / switches
            root.querySelectorAll('[data-studio-checkbox]').forEach((cb) => {
                cb.checked = Boolean(getByPath(currentState, cb.dataset.studioCheckbox));
            });

            // Text / URL inputs
            root.querySelectorAll('[data-studio-text]').forEach((input) => {
                const path = input.dataset.studioText;
                const val = getByPath(currentState, path);
                if (document.activeElement !== input) {
                    input.value = val ? String(val) : '';
                }
            });

            // Brand & Legal inputs
            root.querySelectorAll('[data-studio-brand-field]').forEach((input) => {
                const key = input.dataset.studioBrandField;
                if (key && Object.prototype.hasOwnProperty.call(currentBrandState, key) && document.activeElement !== input) {
                    input.value = currentBrandState[key] || '';
                }
            });
        }

        function setColorValue(path, hexValue) {
            const normalized = validHex(hexValue);
            if (!normalized) return;
            setByPath(currentState, path, normalized);
            if (path === 'colors.pageBackground' || path === 'page.backgroundColor') {
                currentState.colors.pageBackground = normalized;
                currentState.page.backgroundColor = normalized;
            }
            syncControlsFromState();
            applyThemeToStage();
            updateDirtyUi();
        }

        function setActiveScreen(index) {
            activeScreenIndex = ((index % SCREEN_IDS.length) + SCREEN_IDS.length) % SCREEN_IDS.length;
            const targetId = SCREEN_IDS[activeScreenIndex];
            if (screenSelect) {
                screenSelect.value = targetId;
            }
            if (screenCounter) {
                screenCounter.textContent = `${activeScreenIndex + 1} / ${SCREEN_IDS.length}`;
            }
            root.querySelectorAll('[data-studio-screen]').forEach((el) => {
                el.hidden = el.dataset.studioScreen !== targetId;
            });
        }

        function setActiveTab(tabName) {
            root.querySelectorAll('[data-studio-tab]').forEach((tab) => {
                const active = tab.dataset.studioTab === tabName;
                tab.setAttribute('aria-selected', active ? 'true' : 'false');
            });
            root.querySelectorAll('[data-studio-inspector-panel]').forEach((panel) => {
                panel.hidden = panel.dataset.studioInspectorPanel !== tabName;
            });
        }

        function setAlertPreview(mode) {
            const target = mode === 'error' || mode === 'success' ? mode : 'none';
            if (target !== 'none' && activeScreenIndex !== 0) {
                setActiveScreen(0);
            }
            root.querySelectorAll('[data-studio-preview-alert]').forEach((el) => {
                el.hidden = el.dataset.studioPreviewAlert !== target;
            });
            root.querySelectorAll('[data-studio-alert-preview]').forEach((btn) => {
                const active = btn.dataset.studioAlertPreview === target;
                btn.dataset.active = active ? 'true' : 'false';
                btn.setAttribute('aria-pressed', active ? 'true' : 'false');
            });
        }

        function setViewport(mode) {
            const target = mode === 'mobile' ? 'mobile' : 'desktop';
            if (viewportFrame) {
                viewportFrame.dataset.viewport = target;
            }
            root.querySelectorAll('[data-studio-viewport]').forEach((btn) => {
                const active = btn.dataset.studioViewport === target;
                btn.dataset.active = active ? 'true' : 'false';
                btn.setAttribute('aria-pressed', active ? 'true' : 'false');
            });
        }

        function showToast(category, title) {
            if (!title) return;
            if (typeof window.wardenToast === 'function') {
                window.wardenToast({ category, title, duration: category === 'error' ? 5000 : 3000 });
            }
        }

        function applyPreset(presetId, preserveBrandAssets) {
            const preset = presetMap.get(presetId);
            if (!preset || !preset.themeConfig) return;
            const next = normalizeThemeState(preset.themeConfig);
            if (preserveBrandAssets) {
                next.widget.logoUrl = currentState.widget.logoUrl;
                next.page.faviconUrl = currentState.page.faviconUrl;
            }
            currentState = next;
            syncControlsFromState();
            applyThemeToStage();
            updateDirtyUi();
            return preset;
        }

        async function saveTheme() {
            if (isReadOnly || isSubmitting || !isDirty()) return;
            const saveUrl = root.dataset.saveUrl;
            const csrfHeader = root.dataset.csrfHeader || 'X-CSRF-TOKEN';
            const csrfToken = root.dataset.csrfToken || '';
            if (!saveUrl) return;

            isSubmitting = true;
            if (dirtyText) {
                dirtyText.textContent = root.dataset.msgSaving || 'Saving...';
            }
            if (saveBtn) saveBtn.disabled = true;
            if (discardBtn) discardBtn.disabled = true;

            try {
                const body = new URLSearchParams();
                body.set('themeConfigJson', JSON.stringify(toPersistencePayload(currentState)));
                body.set('displayName', currentBrandState.displayName || '');
                body.set('footerText', currentBrandState.footerText || '');
                body.set('supportUrl', currentBrandState.supportUrl || '');
                body.set('privacyUrl', currentBrandState.privacyUrl || '');
                body.set('termsUrl', currentBrandState.termsUrl || '');

                const response = await fetch(saveUrl, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                        'Accept': 'application/json',
                        [csrfHeader]: csrfToken
                    },
                    credentials: 'same-origin',
                    body: body.toString()
                });

                const data = await response.json().catch(() => ({}));
                if (!response.ok) {
                    const errMsg = data.error || root.dataset.msgSaveError || 'Could not save theme.';
                    showToast('error', errMsg);
                    return;
                }

                if (data.themeConfig) {
                    savedState = normalizeThemeState(data.themeConfig);
                    currentState = deepClone(savedState);
                } else {
                    savedState = deepClone(currentState);
                }
                if (data.brand) {
                    savedBrandState = normalizeBrandState(data.brand);
                    currentBrandState = deepClone(savedBrandState);
                } else {
                    savedBrandState = deepClone(currentBrandState);
                }
                syncControlsFromState();
                applyThemeToStage();
                applyBrandToStage();
                showToast('success', data.message || root.dataset.msgSaved || 'Theme saved and published.');
            } catch (_) {
                showToast('error', root.dataset.msgSaveError || 'Could not save theme.');
            } finally {
                isSubmitting = false;
                updateDirtyUi();
            }
        }

        // Prevent navigation/submission inside mock preview stage
        root.addEventListener('click', (e) => {
            if (e.target?.closest?.('[data-studio-preview-noop]')) {
                e.preventDefault();
                return;
            }

            const tabBtn = e.target?.closest?.('[data-studio-tab]');
            if (tabBtn) {
                setActiveTab(tabBtn.dataset.studioTab);
                return;
            }

            if (e.target?.closest?.('[data-studio-prev-screen]')) {
                setActiveScreen(activeScreenIndex - 1);
                return;
            }
            if (e.target?.closest?.('[data-studio-next-screen]')) {
                setActiveScreen(activeScreenIndex + 1);
                return;
            }

            const viewportBtn = e.target?.closest?.('[data-studio-viewport]');
            if (viewportBtn) {
                setViewport(viewportBtn.dataset.studioViewport);
                return;
            }

            if (isReadOnly) return;

            const alertPreviewBtn = e.target?.closest?.('[data-studio-alert-preview]');
            if (alertPreviewBtn) {
                setAlertPreview(alertPreviewBtn.dataset.studioAlertPreview);
                return;
            }

            const presetBtn = e.target?.closest?.('[data-studio-preset-id]');
            if (presetBtn) {
                const applied = applyPreset(presetBtn.dataset.studioPresetId, true);
                if (applied) {
                    const tpl = root.dataset.msgPresetApplied || 'Applied "{0}" preset.';
                    showToast('info', tpl.replace('{0}', applied.name));
                }
                return;
            }

            const boldBtn = e.target?.closest?.('[data-studio-bold]');
            if (boldBtn) {
                const path = boldBtn.dataset.studioBold;
                setByPath(currentState, path, !Boolean(getByPath(currentState, path)));
                syncControlsFromState();
                applyThemeToStage();
                updateDirtyUi();
                return;
            }

            const segBtn = e.target?.closest?.('[data-studio-segment]');
            if (segBtn) {
                const path = segBtn.dataset.studioSegment;
                const val = segBtn.dataset.value;
                setByPath(currentState, path, val);

                if (path === 'borders.buttonsStyle') {
                    if (val === 'SHARP') currentState.borders.buttonBorderRadiusPx = 0;
                    else if (val === 'PILL') currentState.borders.buttonBorderRadiusPx = 32;
                    else if (currentState.borders.buttonBorderRadiusPx === 0 || currentState.borders.buttonBorderRadiusPx === 32) {
                        currentState.borders.buttonBorderRadiusPx = 6;
                    }
                } else if (path === 'borders.inputsStyle') {
                    if (val === 'SHARP') currentState.borders.inputBorderRadiusPx = 0;
                    else if (val === 'PILL') currentState.borders.inputBorderRadiusPx = 32;
                    else if (currentState.borders.inputBorderRadiusPx === 0 || currentState.borders.inputBorderRadiusPx === 32) {
                        currentState.borders.inputBorderRadiusPx = 6;
                    }
                }

                syncControlsFromState();
                applyThemeToStage();
                updateDirtyUi();
                return;
            }

            if (e.target?.closest?.('[data-studio-discard]')) {
                currentState = deepClone(savedState);
                currentBrandState = deepClone(savedBrandState);
                syncControlsFromState();
                applyThemeToStage();
                applyBrandToStage();
                updateDirtyUi();
                showToast('info', root.dataset.msgDiscarded || 'Unsaved changes discarded.');
                return;
            }

            if (e.target?.closest?.('[data-studio-reset-open]')) {
                if (resetDialog && typeof resetDialog.showModal === 'function') {
                    resetDialog.showModal();
                }
                return;
            }

            if (e.target?.closest?.('[data-studio-reset-cancel]')) {
                if (resetDialog && resetDialog.open) resetDialog.close();
                return;
            }

            if (e.target?.closest?.('[data-studio-reset-confirm]')) {
                if (resetDialog && resetDialog.open) resetDialog.close();
                const defaultPresetId = root.dataset.defaultPresetId || 'warden-dark';
                currentBrandState = normalizeBrandState({});
                applyPreset(defaultPresetId, false);
                applyBrandToStage();
                updateDirtyUi();
                showToast('info', root.dataset.msgReset || 'Theme reset to Warden Dark default. Click Save & Publish to apply.');
                return;
            }

            if (e.target === resetDialog && resetDialog && resetDialog.open) {
                resetDialog.close();
            }
        });

        if (screenSelect) {
            screenSelect.addEventListener('change', () => {
                const idx = SCREEN_IDS.indexOf(screenSelect.value);
                if (idx >= 0) setActiveScreen(idx);
            });
        }

        root.addEventListener('input', (e) => {
            if (isReadOnly) return;
            const target = e.target;
            if (!target) return;

            if (target.dataset.studioColorPicker) {
                const path = target.dataset.studioColorPicker;
                setColorValue(path, target.value);
                if (path === 'colors.error') setAlertPreview('error');
                else if (path === 'colors.success') setAlertPreview('success');
                return;
            }

            if (target.dataset.studioColorHex) {
                const path = target.dataset.studioColorHex;
                const hex = validHex(target.value);
                if (hex) {
                    setColorValue(path, hex);
                    if (path === 'colors.error') setAlertPreview('error');
                    else if (path === 'colors.success') setAlertPreview('success');
                }
                return;
            }

            if (target.dataset.studioRange) {
                const path = target.dataset.studioRange;
                const bounds = NUMBER_BOUNDS[path] || [0, 100, 0];
                const val = clampInt(target.value, bounds[0], bounds[1], bounds[2]);
                setByPath(currentState, path, val);
                if (path === 'borders.buttonBorderRadiusPx') {
                    currentState.borders.buttonsStyle = val === 0 ? 'SHARP' : 'ROUNDED';
                } else if (path === 'borders.inputBorderRadiusPx') {
                    currentState.borders.inputsStyle = val === 0 ? 'SHARP' : 'ROUNDED';
                }
                syncControlsFromState();
                applyThemeToStage();
                updateDirtyUi();
                return;
            }

            if (target.dataset.studioNumber) {
                const path = target.dataset.studioNumber;
                const bounds = NUMBER_BOUNDS[path];
                const parsed = parseInt(target.value, 10);
                if (bounds && Number.isFinite(parsed) && parsed >= bounds[0] && parsed <= bounds[1]) {
                    setByPath(currentState, path, parsed);
                    applyThemeToStage();
                    updateDirtyUi();
                }
                return;
            }

            if (target.dataset.studioText) {
                setByPath(currentState, target.dataset.studioText, target.value.trim());
                applyThemeToStage();
                updateDirtyUi();
                return;
            }

            if (target.dataset.studioBrandField) {
                const key = target.dataset.studioBrandField;
                if (Object.prototype.hasOwnProperty.call(currentBrandState, key)) {
                    currentBrandState[key] = target.value.trim();
                    applyBrandToStage();
                    updateDirtyUi();
                }
            }
        });

        root.addEventListener('change', (e) => {
            if (isReadOnly) return;
            const target = e.target;
            if (!target) return;

            if (target.dataset.studioColorHex) {
                const path = target.dataset.studioColorHex;
                const hex = validHex(target.value);
                if (hex) {
                    setColorValue(path, hex);
                } else {
                    target.value = getByPath(currentState, path) || '#000000';
                }
                return;
            }

            if (target.dataset.studioField) {
                setByPath(currentState, target.dataset.studioField, target.value);
                applyThemeToStage();
                updateDirtyUi();
                return;
            }

            if (target.dataset.studioCheckbox) {
                setByPath(currentState, target.dataset.studioCheckbox, Boolean(target.checked));
                applyThemeToStage();
                updateDirtyUi();
                return;
            }

            if (target.dataset.studioNumber) {
                const path = target.dataset.studioNumber;
                const bounds = NUMBER_BOUNDS[path] || [0, 100, 100];
                const val = clampInt(target.value, bounds[0], bounds[1], bounds[2]);
                setByPath(currentState, path, val);
                target.value = String(val);
                applyThemeToStage();
                updateDirtyUi();
            }
        });

        if (saveForm) {
            saveForm.addEventListener('submit', (e) => {
                e.preventDefault();
                saveTheme();
            });
        }

        window.addEventListener('beforeunload', (e) => {
            if (isDirty()) {
                e.preventDefault();
                e.returnValue = '';
            }
        });

        // Initial hydration
        setActiveTab('colors');
        setActiveScreen(0);
        setViewport('desktop');
        syncControlsFromState();
        applyThemeToStage();
        applyBrandToStage();
        updateDirtyUi();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initStudio);
    } else {
        initStudio();
    }
})();
