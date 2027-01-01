(() => {
    const HEX_PATTERN = /^#[0-9a-fA-F]{6}$/;
    const SAFE_FONT_PATH_PATTERN = /^\/fonts\/[a-z0-9-]+\.woff2$/;
    const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;
    const ALLOWED_VARS = new Set(['realmName', 'clientName', 'organizationName', 'connectionName']);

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

    function deepClone(value) {
        return JSON.parse(JSON.stringify(value));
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

    function formatTemplate(template, ...args) {
        if (typeof template !== 'string') return '';
        return template.replace(/\{(\d+)\}/g, (match, index) => {
            const idx = Number(index);
            return idx >= 0 && idx < args.length ? String(args[idx]) : match;
        });
    }

    /**
     * Strict single-pass, literal-only substitution matching BrandingTextResolver.interpolate.
     * Substituted values are never re-scanned and unknown tokens remain untouched.
     */
    function interpolate(template, vars) {
        if (typeof template !== 'string' || !template || !template.includes('${')) {
            return typeof template === 'string' ? template : '';
        }
        const safeVars = vars || {};
        let out = '';
        let idx = 0;
        const len = template.length;
        while (idx < len) {
            const start = template.indexOf('${', idx);
            if (start < 0) {
                out += template.slice(idx);
                break;
            }
            out += template.slice(idx, start);
            const end = template.indexOf('}', start + 2);
            if (end < 0) {
                out += template.slice(start);
                break;
            }
            const tokenName = template.slice(start + 2, end);
            if (ALLOWED_VARS.has(tokenName)) {
                const replacement = safeVars[tokenName];
                if (typeof replacement === 'string') {
                    out += replacement;
                }
                idx = end + 1;
            } else {
                out += '${';
                idx = start + 2;
            }
        }
        return out;
    }

    function normalizeOverrides(raw) {
        const clean = {};
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            return clean;
        }
        Object.keys(raw).sort().forEach((localeKey) => {
            const screens = raw[localeKey];
            if (!screens || typeof screens !== 'object' || Array.isArray(screens)) return;
            const normScreens = {};
            Object.keys(screens).sort().forEach((screenKey) => {
                const fields = screens[screenKey];
                if (!fields || typeof fields !== 'object' || Array.isArray(fields)) return;
                const normFields = {};
                Object.keys(fields).sort().forEach((fieldKey) => {
                    const val = fields[fieldKey];
                    if (typeof val !== 'string') return;
                    const trimmed = val.trim();
                    if (trimmed.length > 0) {
                        normFields[fieldKey] = trimmed;
                    }
                });
                if (Object.keys(normFields).length > 0) {
                    normScreens[screenKey] = normFields;
                }
            });
            if (Object.keys(normScreens).length > 0) {
                clean[localeKey] = normScreens;
            }
        });
        return clean;
    }

    function validHex(value) {
        if (typeof value !== 'string') return null;
        const trimmed = value.trim();
        return HEX_PATTERN.test(trimmed) ? trimmed.toLowerCase() : null;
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
        return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    }

    const DARK_REF_LUMINANCE = relativeLuminance('#0a0a0a');

    function isLightSurface(hex) {
        const bgLum = relativeLuminance(hex);
        const contrastWithWhite = (1.0 + 0.05) / (bgLum + 0.05);
        const contrastWithDark = (Math.max(bgLum, DARK_REF_LUMINANCE) + 0.05)
            / (Math.min(bgLum, DARK_REF_LUMINANCE) + 0.05);
        return contrastWithDark > contrastWithWhite;
    }

    function scaledPx(basePx, pct) {
        const px = (basePx * pct) / 100;
        if (Math.abs(px - Math.round(px)) < 0.005) {
            return `${Math.round(px)}px`;
        }
        return `${px.toFixed(2).replace(/0$/, '')}px`;
    }

    function resolveShapeRadius(style, radiusPx) {
        if (style === 'SHARP') return '0px';
        if (style === 'PILL') return '9999px';
        return `${radiusPx}px`;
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

    function applyStageLayoutAndFallbackTheme(stage, brandRow, theme, fontMap) {
        if (!stage || !theme) return;
        const w = theme.widget || {};
        const p = theme.page || {};
        const f = theme.fonts || {};

        if (typeof p.pageLayout === 'string' && p.pageLayout) {
            stage.setAttribute('data-page-layout', p.pageLayout.toLowerCase());
        }
        if (typeof w.logoPosition === 'string' && w.logoPosition) {
            stage.setAttribute('data-logo-position', w.logoPosition.toLowerCase());
            if (brandRow) {
                brandRow.hidden = w.logoPosition.toUpperCase() === 'NONE';
            }
        }
        if (typeof w.headerTextAlignment === 'string' && w.headerTextAlignment) {
            stage.setAttribute('data-header-align', w.headerTextAlignment.toLowerCase());
        }
        if (typeof w.socialButtonsLayout === 'string' && w.socialButtonsLayout) {
            stage.setAttribute('data-social-layout', w.socialButtonsLayout.toLowerCase());
        }

        const fontMeta = fontMap.get(f.fontFamily) || fontMap.get('GEIST');
        if (fontMeta) loadFontOnDemand(fontMeta);

        if (!theme.colors) return;
        const computedPageBg = window.getComputedStyle(stage).getPropertyValue('--wb-page-bg').trim();
        if (computedPageBg) {
            return;
        }
        const c = theme.colors;
        const b = theme.borders || {};

        const basePx = Number(f.referenceTextSizePx || 16);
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
            '--wb-font-size-base': `${basePx}px`,
            '--wb-title-size': scaledPx(basePx, Number(f.titleSizePct || 150)),
            '--wb-title-weight': f.titleBold !== false ? '600' : '400',
            '--wb-subtitle-size': scaledPx(basePx, Number(f.subtitleSizePct || 88)),
            '--wb-subtitle-weight': f.subtitleBold ? '600' : '400',
            '--wb-body-size': scaledPx(basePx, Number(f.bodySizePct || 88)),
            '--wb-body-weight': f.bodyBold ? '600' : '400',
            '--wb-btn-size': scaledPx(basePx, Number(f.buttonsSizePct || 88)),
            '--wb-btn-weight': f.buttonsBold !== false ? '600' : '500',
            '--wb-label-size': scaledPx(basePx, Number(f.inputLabelsSizePct || 88)),
            '--wb-label-weight': f.inputLabelsBold ? '600' : '500',
            '--wb-link-size': scaledPx(basePx, Number(f.linksSizePct || 88)),
            '--wb-link-weight': f.linksBold !== false ? '600' : '400',
            '--wb-link-decoration': f.linksStyle === 'UNDERLINED' ? 'underline' : 'none',
            '--wb-btn-border-width': `${Number(b.buttonBorderWeightPx ?? 1)}px`,
            '--wb-btn-radius': resolveShapeRadius(b.buttonsStyle || 'ROUNDED', Number(b.buttonBorderRadiusPx ?? 6)),
            '--wb-input-border-width': `${Number(b.inputBorderWeightPx ?? 1)}px`,
            '--wb-input-radius': resolveShapeRadius(b.inputsStyle || 'ROUNDED', Number(b.inputBorderRadiusPx ?? 6)),
            '--wb-widget-radius': `${Number(b.widgetCornerRadiusPx ?? 12)}px`,
            '--wb-widget-border-width': `${Number(b.widgetBorderWeightPx ?? 1)}px`,
            '--wb-widget-shadow': b.showWidgetShadow !== false ? WIDGET_SHADOW_CSS : 'none',
            '--wb-logo-height': `${Number(w.logoHeightPx || 48)}px`
        };

        Object.entries(props).forEach(([prop, val]) => {
            stage.style.setProperty(prop, val);
        });
    }

    function initTextStudio() {
        const root = document.getElementById('branding-text-studio');
        if (!root || root.dataset.studioBound === 'true') return;
        root.dataset.studioBound = 'true';

        const isReadOnly = root.dataset.readOnly === 'true';
        const realmDisplayName = root.dataset.realmDisplayName || 'Warden';
        const schema = parseJsonSafe(root.dataset.schema, { locales: [], screens: [], variables: [], maxValueLength: 500 });
        const defaultMessages = parseJsonSafe(root.dataset.defaultMessages, {});
        const effectiveTheme = parseJsonSafe(root.dataset.effectiveTheme, null);
        const fonts = parseJsonSafe(root.dataset.fonts, []);
        const fontMap = new Map(fonts.map((f) => [f.name, f]));

        const locales = Array.isArray(schema.locales) && schema.locales.length > 0
            ? schema.locales
            : [{ code: 'en', name: 'English' }, { code: 'tr', name: 'Türkçe' }];
        const localeNameMap = new Map(locales.map((l) => [l.code, l.name]));

        const screens = Array.isArray(schema.screens) && schema.screens.length > 0
            ? schema.screens
            : [
                { id: 'login', label: 'Login', fields: [] },
                { id: 'signup', label: 'Sign Up', fields: [] },
                { id: 'mfa', label: 'MFA Verification', fields: [] },
                { id: 'passkey', label: 'Passkey', fields: [] },
                { id: 'passwordless', label: 'Passwordless Email', fields: [] },
                { id: 'forgot-password', label: 'Forgot Password', fields: [] },
                { id: 'consent', label: 'OAuth2 Consent', fields: [] },
                { id: 'device-code', label: 'Device Code', fields: [] }
            ];
        const screenIds = screens.map((s) => s.id);
        const screenMetaMap = new Map(screens.map((s) => [s.id, s]));
        const maxValueLength = Number(schema.maxValueLength || 500);

        let savedState = normalizeOverrides(parseJsonSafe(root.dataset.initialOverrides, {}));
        let currentState = deepClone(savedState);
        let activeLocale = localeNameMap.has(root.dataset.initialLocale)
            ? root.dataset.initialLocale
            : locales[0].code;
        let activeScreenIndex = 0;
        let activeMode = 'fields';
        let hasJsonError = false;
        let isSubmitting = false;
        let lastFocusedTarget = null;

        const stage = root.querySelector('[data-studio-stage]');
        const brandRow = root.querySelector('[data-studio-brand-row]');
        const viewportFrame = root.querySelector('[data-studio-viewport-frame]');
        const screenSelect = root.querySelector('[data-studio-screen-select]');
        const screenCounter = root.querySelector('[data-studio-screen-counter]');
        const dirtyIndicator = root.querySelector('[data-studio-dirty-indicator]');
        const dirtyText = root.querySelector('[data-studio-dirty-text]');
        const discardBtn = root.querySelector('[data-studio-discard]');
        const saveBtn = root.querySelector('[data-studio-save]');
        const saveForm = document.getElementById('branding-text-studio-save-form');
        const hiddenJsonInput = root.querySelector('[data-studio-json-input]');
        const resetDialog = document.getElementById('text-studio-reset-dialog');
        const resetScreenBtn = root.querySelector('[data-text-reset-screen]');
        const localeSearchInput = root.querySelector('[data-text-locale-search]');
        const localeEmptyEl = root.querySelector('[data-text-locale-empty]');
        const totalSummaryEl = root.querySelector('[data-text-total-summary]');
        const inspectorTitleEl = root.querySelector('[data-text-inspector-title]');
        const scopeHintEl = root.querySelector('[data-text-scope-hint]');
        const pageTitlePreviewEl = root.querySelector('[data-text-page-title]');
        const jsonEditor = root.querySelector('[data-text-json-editor]');
        const jsonDescriptionEl = root.querySelector('[data-text-json-description]');
        const jsonErrorBox = root.querySelector('[data-text-json-error]');
        const jsonErrorText = root.querySelector('[data-text-json-error-text]');
        const jsonAllowedKeysEl = root.querySelector('[data-text-json-allowed-keys]');
        const logoImg = root.querySelector('img[data-studio-logo-img]');
        const logoDefault = root.querySelector('[data-studio-logo-default]');

        if (logoImg && logoDefault) {
            logoImg.addEventListener('error', () => {
                logoImg.hidden = true;
                logoDefault.hidden = false;
            });
            applySafeLogoImage(logoImg, logoDefault, root.dataset.logoUrl || '', realmDisplayName);
        }

        applyStageLayoutAndFallbackTheme(stage, brandRow, effectiveTheme, fontMap);

        // Clear pre-filled static values on preview inputs with customizable placeholders so live placeholders show cleanly
        root.querySelectorAll('input[data-text-slot][data-text-attr="placeholder"]').forEach((inputEl) => {
            if (inputEl instanceof HTMLInputElement) {
                inputEl.value = '';
            }
        });

        function activeScreenId() {
            return screenIds[activeScreenIndex] || 'login';
        }

        function getFieldOverride(localeCode, screenId, fieldKey) {
            return currentState?.[localeCode]?.[screenId]?.[fieldKey] || '';
        }

        function getDefaultMessage(localeCode, screenId, fieldKey) {
            return defaultMessages?.[localeCode]?.[screenId]?.[fieldKey]
                ?? defaultMessages?.en?.[screenId]?.[fieldKey]
                ?? '';
        }

        function setFieldOverride(localeCode, screenId, fieldKey, rawValue) {
            const trimmed = typeof rawValue === 'string' ? rawValue.trim() : '';
            if (!trimmed) {
                if (currentState[localeCode]?.[screenId]) {
                    delete currentState[localeCode][screenId][fieldKey];
                    if (Object.keys(currentState[localeCode][screenId]).length === 0) {
                        delete currentState[localeCode][screenId];
                    }
                    if (Object.keys(currentState[localeCode]).length === 0) {
                        delete currentState[localeCode];
                    }
                }
                return;
            }
            if (!currentState[localeCode]) currentState[localeCode] = {};
            if (!currentState[localeCode][screenId]) currentState[localeCode][screenId] = {};
            currentState[localeCode][screenId][fieldKey] = trimmed;
        }

        function setScreenOverrides(localeCode, screenId, fieldMap) {
            const cleanFields = {};
            Object.entries(fieldMap || {}).forEach(([k, v]) => {
                if (typeof v === 'string' && v.trim().length > 0) {
                    cleanFields[k] = v.trim();
                }
            });
            if (Object.keys(cleanFields).length === 0) {
                if (currentState[localeCode]) {
                    delete currentState[localeCode][screenId];
                    if (Object.keys(currentState[localeCode]).length === 0) {
                        delete currentState[localeCode];
                    }
                }
                return;
            }
            if (!currentState[localeCode]) currentState[localeCode] = {};
            currentState[localeCode][screenId] = cleanFields;
        }

        function countLocaleOverrides(localeCode) {
            const screensObj = currentState[localeCode];
            if (!screensObj) return 0;
            let count = 0;
            Object.values(screensObj).forEach((fields) => {
                count += Object.keys(fields || {}).length;
            });
            return count;
        }

        function countTotalOverrides() {
            let total = 0;
            Object.keys(currentState).forEach((loc) => {
                total += countLocaleOverrides(loc);
            });
            return total;
        }

        function countCurrentScreenOverrides() {
            const screenFields = currentState?.[activeLocale]?.[activeScreenId()];
            return screenFields ? Object.keys(screenFields).length : 0;
        }

        function isDirty() {
            return JSON.stringify(normalizeOverrides(currentState))
                !== JSON.stringify(normalizeOverrides(savedState));
        }

        function showToast(category, title) {
            if (!title) return;
            if (typeof window.wardenToast === 'function') {
                window.wardenToast({ category, title, duration: category === 'error' ? 5000 : 3000 });
            }
        }

        function buildSampleVars(connectionName) {
            return {
                realmName: realmDisplayName,
                clientName: 'My App',
                organizationName: 'Acme Corp',
                connectionName: connectionName || 'Google'
            };
        }

        function resolveEffectivePreviewText(localeCode, screenId, fieldKey, connectionName) {
            const custom = getFieldOverride(localeCode, screenId, fieldKey);
            const rawTemplate = custom || getDefaultMessage(localeCode, screenId, fieldKey);
            return interpolate(rawTemplate, buildSampleVars(connectionName));
        }

        function updateLivePreview() {
            const screenId = activeScreenId();

            // Update simulated browser tab title
            if (pageTitlePreviewEl) {
                pageTitlePreviewEl.textContent = resolveEffectivePreviewText(activeLocale, screenId, 'pageTitle', 'Google');
            }

            // Update all semantic [data-text-slot] elements for the active screen using .textContent / .placeholder
            root.querySelectorAll(`[data-text-screen="${CSS.escape(screenId)}"][data-text-slot]`).forEach((el) => {
                const fieldKey = el.dataset.textSlot;
                if (!fieldKey) return;
                const connectionName = el.dataset.textConnection || 'Google';
                const rendered = resolveEffectivePreviewText(activeLocale, screenId, fieldKey, connectionName);
                if (el.dataset.textAttr === 'placeholder' && el instanceof HTMLInputElement) {
                    el.placeholder = rendered;
                } else {
                    el.textContent = rendered;
                }
            });
        }

        function updateLocaleCountsAndSummary() {
            root.querySelectorAll('[data-text-locale-count]').forEach((badge) => {
                const code = badge.dataset.textLocaleCount;
                const count = countLocaleOverrides(code);
                badge.textContent = String(count);
                badge.setAttribute('data-variant', count > 0 ? 'secondary' : 'outline');
            });

            if (totalSummaryEl) {
                const total = countTotalOverrides();
                totalSummaryEl.textContent = total > 0
                    ? formatTemplate(root.dataset.msgTotalOverrides || '{0} active overrides', total)
                    : (root.dataset.msgDefaultCopy || 'Using default copy');
            }

            if (resetScreenBtn) {
                resetScreenBtn.disabled = isReadOnly || countCurrentScreenOverrides() === 0;
            }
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
                saveBtn.disabled = isReadOnly || isSubmitting || !dirty || hasJsonError;
            }
            if (hiddenJsonInput) {
                hiddenJsonInput.value = JSON.stringify(normalizeOverrides(currentState));
            }
        }

        function updateScopeHeaders() {
            const screenId = activeScreenId();
            const screenMeta = screenMetaMap.get(screenId) || { id: screenId, label: screenId, fields: [] };
            const localeName = localeNameMap.get(activeLocale) || activeLocale;

            if (inspectorTitleEl) {
                inspectorTitleEl.textContent = screenMeta.label;
            }
            if (scopeHintEl) {
                scopeHintEl.textContent = formatTemplate(
                    root.dataset.msgScopeHint || 'Editing {0} ({1}) · {2}',
                    localeName,
                    activeLocale,
                    screenMeta.label
                );
            }
            if (jsonDescriptionEl) {
                jsonDescriptionEl.textContent = formatTemplate(
                    root.dataset.msgJsonDescription || 'Edit JSON overrides for {0} ({1}) · {2}.',
                    localeName,
                    activeLocale,
                    screenMeta.label
                );
            }
            if (jsonAllowedKeysEl) {
                jsonAllowedKeysEl.textContent = (screenMeta.fields || []).join(', ');
            }
        }

        function syncFieldInputs() {
            const screenId = activeScreenId();
            root.querySelectorAll('[data-text-fields-screen]').forEach((panel) => {
                panel.hidden = panel.dataset.textFieldsScreen !== screenId;
            });

            const activePanel = root.querySelector(`[data-text-fields-screen="${CSS.escape(screenId)}"]`);
            if (!activePanel) return;

            activePanel.querySelectorAll('[data-text-input-field]').forEach((input) => {
                if (!(input instanceof HTMLInputElement)) return;
                const fieldKey = input.dataset.textInputField;
                const customVal = getFieldOverride(activeLocale, screenId, fieldKey);
                const defaultVal = getDefaultMessage(activeLocale, screenId, fieldKey);

                input.placeholder = defaultVal;
                if (document.activeElement !== input) {
                    input.value = customVal;
                }

                const row = input.closest('[data-text-field-row]');
                const customized = customVal.length > 0;
                if (row) {
                    row.dataset.customized = customized ? 'true' : 'false';
                    const dot = row.querySelector('[data-text-custom-dot]');
                    if (dot) dot.hidden = !customized;
                    const clearBtn = row.querySelector('[data-text-clear-field]');
                    if (clearBtn) clearBtn.hidden = !customized;
                }
            });
        }

        function setJsonValidationError(message) {
            hasJsonError = Boolean(message);
            if (jsonEditor) {
                jsonEditor.setAttribute('aria-invalid', hasJsonError ? 'true' : 'false');
            }
            if (jsonErrorBox && jsonErrorText) {
                jsonErrorText.textContent = message || '';
                jsonErrorBox.hidden = !hasJsonError;
            }
            updateDirtyUi();
        }

        function syncJsonEditorFromState() {
            if (!jsonEditor) return;
            const screenOverrides = currentState?.[activeLocale]?.[activeScreenId()] || {};
            jsonEditor.value = JSON.stringify(screenOverrides, null, 2);
            setJsonValidationError(null);
        }

        function validateAndApplyJsonText(rawText) {
            const screenId = activeScreenId();
            const screenMeta = screenMetaMap.get(screenId) || { fields: [] };
            const allowedKeys = new Set(screenMeta.fields || []);

            const trimmed = (rawText || '').trim();
            if (!trimmed) {
                setScreenOverrides(activeLocale, screenId, {});
                setJsonValidationError(null);
                syncFieldInputs();
                updateLivePreview();
                updateLocaleCountsAndSummary();
                updateDirtyUi();
                return true;
            }

            let parsed;
            try {
                parsed = JSON.parse(trimmed);
            } catch (err) {
                setJsonValidationError(formatTemplate(
                    root.dataset.msgErrSyntax || 'Invalid JSON syntax: {0}',
                    err && err.message ? err.message : 'Parse error'
                ));
                return false;
            }

            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                setJsonValidationError(root.dataset.msgErrNotObject || 'JSON root must be an object.');
                return false;
            }

            const cleaned = {};
            for (const [key, val] of Object.entries(parsed)) {
                if (!allowedKeys.has(key)) {
                    setJsonValidationError(formatTemplate(
                        root.dataset.msgErrUnknownKey || 'Unsupported field key: "{0}".',
                        key
                    ));
                    return false;
                }
                if (val === null || val === undefined) {
                    continue;
                }
                if (typeof val !== 'string') {
                    setJsonValidationError(formatTemplate(
                        root.dataset.msgErrNotString || 'Value for "{0}" must be a string.',
                        key
                    ));
                    return false;
                }
                const normalizedVal = val.trim();
                if (!normalizedVal) {
                    continue;
                }
                if (CONTROL_CHAR_PATTERN.test(normalizedVal)) {
                    setJsonValidationError(formatTemplate(
                        root.dataset.msgErrControlChars || 'Value for "{0}" must not contain control characters.',
                        key
                    ));
                    return false;
                }
                if (normalizedVal.length > maxValueLength) {
                    setJsonValidationError(formatTemplate(
                        root.dataset.msgErrTooLong || 'Value for "{0}" must not exceed {1} characters.',
                        key,
                        maxValueLength
                    ));
                    return false;
                }
                cleaned[key] = normalizedVal;
            }

            setScreenOverrides(activeLocale, screenId, cleaned);
            setJsonValidationError(null);
            syncFieldInputs();
            updateLivePreview();
            updateLocaleCountsAndSummary();
            updateDirtyUi();
            return true;
        }

        function setActiveLocale(localeCode) {
            if (!localeNameMap.has(localeCode)) return;
            activeLocale = localeCode;
            lastFocusedTarget = null;
            root.querySelectorAll('[data-text-locale]').forEach((btn) => {
                btn.setAttribute('aria-selected', btn.dataset.textLocale === activeLocale ? 'true' : 'false');
            });
            updateScopeHeaders();
            syncFieldInputs();
            syncJsonEditorFromState();
            updateLivePreview();
            updateLocaleCountsAndSummary();
            updateDirtyUi();
        }

        function setActiveScreen(index) {
            activeScreenIndex = ((index % screenIds.length) + screenIds.length) % screenIds.length;
            const targetId = activeScreenId();
            lastFocusedTarget = null;
            if (screenSelect) {
                screenSelect.value = targetId;
            }
            if (screenCounter) {
                screenCounter.textContent = `${activeScreenIndex + 1} / ${screenIds.length}`;
            }
            root.querySelectorAll('[data-studio-screen]').forEach((el) => {
                el.hidden = el.dataset.studioScreen !== targetId;
            });
            updateScopeHeaders();
            syncFieldInputs();
            syncJsonEditorFromState();
            updateLivePreview();
            updateLocaleCountsAndSummary();
            updateDirtyUi();
        }

        function setActiveMode(mode) {
            const nextMode = mode === 'json' ? 'json' : 'fields';
            if (nextMode === activeMode) return;
            activeMode = nextMode;

            root.querySelectorAll('[data-text-mode]').forEach((btn) => {
                const isActive = btn.dataset.textMode === activeMode;
                btn.setAttribute('data-variant', isActive ? 'primary' : 'outline');
                btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
            });

            root.querySelectorAll('[data-text-mode-panel]').forEach((panel) => {
                panel.hidden = panel.dataset.textModePanel !== activeMode;
            });

            if (activeMode === 'json') {
                syncJsonEditorFromState();
                lastFocusedTarget = jsonEditor;
            } else {
                // Switching back to Fields restores valid state and clears stale JSON syntax error
                setJsonValidationError(null);
                syncFieldInputs();
                lastFocusedTarget = null;
            }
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

        function insertVariableToken(token) {
            if (!token) return;
            if (isReadOnly) {
                copyTokenFallback(token);
                return;
            }

            let target = lastFocusedTarget;
            if (activeMode === 'json' && jsonEditor instanceof HTMLTextAreaElement) {
                target = jsonEditor;
            } else if (
                !(target instanceof HTMLInputElement)
                || target.dataset.textInputScreen !== activeScreenId()
                || target.closest('[hidden]')
            ) {
                const firstVisibleInput = root.querySelector(
                    `[data-text-fields-screen="${CSS.escape(activeScreenId())}"] input[data-text-input-field]`
                );
                target = firstVisibleInput instanceof HTMLInputElement ? firstVisibleInput : null;
            }

            if (!target) {
                copyTokenFallback(token);
                return;
            }

            const start = typeof target.selectionStart === 'number' ? target.selectionStart : target.value.length;
            const end = typeof target.selectionEnd === 'number' ? target.selectionEnd : target.value.length;
            const nextValue = target.value.slice(0, start) + token + target.value.slice(end);
            target.value = nextValue;
            target.focus();
            const caret = start + token.length;
            if (typeof target.setSelectionRange === 'function') {
                target.setSelectionRange(caret, caret);
            }
            lastFocusedTarget = target;

            if (target === jsonEditor) {
                validateAndApplyJsonText(target.value);
            } else if (target instanceof HTMLInputElement && target.dataset.textInputField) {
                handleFieldInputChange(target);
            }
        }

        function copyTokenFallback(token) {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                navigator.clipboard.writeText(token).then(() => {
                    showToast('info', formatTemplate(root.dataset.msgTokenCopied || 'Copied {0}.', token));
                }).catch(() => {});
            }
        }

        function handleFieldInputChange(input) {
            const screenId = input.dataset.textInputScreen;
            const fieldKey = input.dataset.textInputField;
            if (!screenId || !fieldKey) return;

            setFieldOverride(activeLocale, screenId, fieldKey, input.value);

            const row = input.closest('[data-text-field-row]');
            const customized = input.value.trim().length > 0;
            if (row) {
                row.dataset.customized = customized ? 'true' : 'false';
                const dot = row.querySelector('[data-text-custom-dot]');
                if (dot) dot.hidden = !customized;
                const clearBtn = row.querySelector('[data-text-clear-field]');
                if (clearBtn) clearBtn.hidden = !customized;
            }

            updateLivePreview();
            updateLocaleCountsAndSummary();
            updateDirtyUi();
        }

        async function saveOverrides() {
            if (isReadOnly || isSubmitting || !isDirty() || hasJsonError) return;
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
                const payloadObj = normalizeOverrides(currentState);
                const body = new URLSearchParams();
                body.set('textOverridesJson', JSON.stringify(payloadObj));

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
                    showToast('error', data.error || root.dataset.msgSaveError || 'Could not save text overrides.');
                    return;
                }

                savedState = normalizeOverrides(data.textOverrides !== undefined ? data.textOverrides : payloadObj);
                currentState = deepClone(savedState);
                syncFieldInputs();
                if (activeMode === 'json') {
                    syncJsonEditorFromState();
                }
                updateLivePreview();
                updateLocaleCountsAndSummary();
                showToast('success', data.message || root.dataset.msgSaved || 'Text overrides saved.');
            } catch (_) {
                showToast('error', root.dataset.msgSaveError || 'Could not save text overrides.');
            } finally {
                isSubmitting = false;
                updateDirtyUi();
            }
        }

        // Event delegation
        root.addEventListener('click', (e) => {
            if (e.target?.closest?.('[data-studio-preview-noop]')) {
                e.preventDefault();
                return;
            }

            const localeBtn = e.target?.closest?.('[data-text-locale]');
            if (localeBtn) {
                setActiveLocale(localeBtn.dataset.textLocale);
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

            const modeBtn = e.target?.closest?.('[data-text-mode]');
            if (modeBtn) {
                setActiveMode(modeBtn.dataset.textMode);
                return;
            }

            const tokenBtn = e.target?.closest?.('[data-text-var-token]');
            if (tokenBtn) {
                insertVariableToken(tokenBtn.dataset.textVarToken);
                return;
            }

            if (isReadOnly) return;

            const clearBtn = e.target?.closest?.('[data-text-clear-field]');
            if (clearBtn) {
                const fieldKey = clearBtn.dataset.textClearField;
                const screenId = activeScreenId();
                setFieldOverride(activeLocale, screenId, fieldKey, '');
                const input = root.querySelector(
                    `input[data-text-input-screen="${CSS.escape(screenId)}"][data-text-input-field="${CSS.escape(fieldKey)}"]`
                );
                if (input instanceof HTMLInputElement) {
                    input.value = '';
                }
                syncFieldInputs();
                updateLivePreview();
                updateLocaleCountsAndSummary();
                updateDirtyUi();
                return;
            }

            if (e.target?.closest?.('[data-text-format-json]')) {
                if (jsonEditor && validateAndApplyJsonText(jsonEditor.value)) {
                    syncJsonEditorFromState();
                }
                return;
            }

            if (e.target?.closest?.('[data-text-reset-screen]')) {
                setScreenOverrides(activeLocale, activeScreenId(), {});
                syncFieldInputs();
                syncJsonEditorFromState();
                updateLivePreview();
                updateLocaleCountsAndSummary();
                updateDirtyUi();
                showToast('info', root.dataset.msgResetScreen || 'Cleared overrides for current screen.');
                return;
            }

            if (e.target?.closest?.('[data-studio-discard]')) {
                currentState = deepClone(savedState);
                syncFieldInputs();
                syncJsonEditorFromState();
                updateLivePreview();
                updateLocaleCountsAndSummary();
                updateDirtyUi();
                showToast('info', root.dataset.msgDiscarded || 'Unsaved changes discarded.');
                return;
            }

            if (e.target?.closest?.('[data-text-reset-all-open]')) {
                if (resetDialog && typeof resetDialog.showModal === 'function') {
                    resetDialog.showModal();
                }
                return;
            }

            if (e.target?.closest?.('[data-text-reset-cancel]')) {
                if (resetDialog && resetDialog.open) resetDialog.close();
                return;
            }

            if (e.target?.closest?.('[data-text-reset-confirm]')) {
                if (resetDialog && resetDialog.open) resetDialog.close();
                currentState = {};
                syncFieldInputs();
                syncJsonEditorFromState();
                updateLivePreview();
                updateLocaleCountsAndSummary();
                updateDirtyUi();
                showToast('info', root.dataset.msgResetAll || 'All text overrides cleared.');
                return;
            }

            if (e.target === resetDialog && resetDialog && resetDialog.open) {
                resetDialog.close();
            }
        });

        root.addEventListener('focusin', (e) => {
            const target = e.target;
            if (target instanceof HTMLInputElement && target.dataset.textInputField) {
                lastFocusedTarget = target;
            } else if (target === jsonEditor) {
                lastFocusedTarget = jsonEditor;
            }
        });

        if (screenSelect) {
            screenSelect.addEventListener('change', () => {
                const idx = screenIds.indexOf(screenSelect.value);
                if (idx >= 0) setActiveScreen(idx);
            });
        }

        if (localeSearchInput) {
            localeSearchInput.addEventListener('input', () => {
                const query = localeSearchInput.value.trim().toLowerCase();
                let visibleCount = 0;
                root.querySelectorAll('[data-text-locale]').forEach((btn) => {
                    const term = (btn.dataset.textLocaleSearchTerm || btn.textContent || '').toLowerCase();
                    const matches = !query || term.includes(query);
                    btn.hidden = !matches;
                    if (matches) visibleCount++;
                });
                if (localeEmptyEl) {
                    localeEmptyEl.hidden = visibleCount > 0;
                }
            });
        }

        root.addEventListener('input', (e) => {
            if (isReadOnly) return;
            const target = e.target;
            if (!target) return;

            if (target instanceof HTMLInputElement && target.dataset.textInputField) {
                handleFieldInputChange(target);
                return;
            }

            if (target === jsonEditor) {
                validateAndApplyJsonText(jsonEditor.value);
            }
        });

        if (saveForm) {
            saveForm.addEventListener('submit', (e) => {
                e.preventDefault();
                saveOverrides();
            });
        }

        window.addEventListener('beforeunload', (e) => {
            if (isDirty()) {
                e.preventDefault();
                e.returnValue = '';
            }
        });

        // Initial hydration
        setViewport('desktop');
        setActiveLocale(activeLocale);
        setActiveScreen(0);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initTextStudio);
    } else {
        initTextStudio();
    }
})();
