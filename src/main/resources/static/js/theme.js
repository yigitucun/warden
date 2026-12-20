(() => {
    const STORAGE_KEY = 'themeMode';
    const root = document.documentElement;
    const mediaQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

    const getStoredPreference = () => {
        try {
            const stored = localStorage.getItem(STORAGE_KEY);
            if (stored === 'dark' || stored === 'light') {
                return stored;
            }
        } catch (_) {
            // Ignore storage access errors
        }
        return 'system';
    };

    const resolveEffectiveDark = (preference) => {
        if (preference === 'dark') return true;
        if (preference === 'light') return false;
        return Boolean(mediaQuery && mediaQuery.matches);
    };

    const syncControls = (preference, isDark) => {
        document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
            btn.setAttribute('aria-pressed', String(isDark));
        });
        document.querySelectorAll('[data-theme-set]').forEach((card) => {
            const matches = card.getAttribute('data-theme-set') === preference;
            card.setAttribute('aria-pressed', String(matches));
            card.dataset.selected = matches ? 'true' : 'false';
        });
    };

    const applyPreference = (preference, persist) => {
        const isDark = resolveEffectiveDark(preference);
        root.classList.toggle('dark', isDark);
        if (persist) {
            try {
                if (preference === 'system') {
                    localStorage.removeItem(STORAGE_KEY);
                } else {
                    localStorage.setItem(STORAGE_KEY, preference);
                }
            } catch (_) {
                // Ignore storage access errors
            }
        }
        syncControls(preference, isDark);
        if (persist) {
            document.dispatchEvent(new CustomEvent('basecoat:theme', { detail: { mode: isDark ? 'dark' : 'light', preference } }));
        }
    };

    const initialPreference = getStoredPreference();
    applyPreference(initialPreference, false);

    document.addEventListener('DOMContentLoaded', () => {
        const pref = getStoredPreference();
        syncControls(pref, resolveEffectiveDark(pref));
    });

    document.addEventListener('htmx:afterSwap', () => {
        const pref = getStoredPreference();
        syncControls(pref, resolveEffectiveDark(pref));
    });

    if (mediaQuery && typeof mediaQuery.addEventListener === 'function') {
        mediaQuery.addEventListener('change', () => {
            if (getStoredPreference() === 'system') {
                applyPreference('system', false);
            }
        });
    }

    document.addEventListener('click', (event) => {
        const setBtn = event.target?.closest?.('[data-theme-set]');
        if (setBtn) {
            const nextPref = setBtn.getAttribute('data-theme-set');
            if (nextPref === 'system' || nextPref === 'light' || nextPref === 'dark') {
                applyPreference(nextPref, true);
            }
            return;
        }

        const toggleBtn = event.target?.closest?.('[data-theme-toggle]');
        if (!toggleBtn) return;

        const nextMode = root.classList.contains('dark') ? 'light' : 'dark';
        applyPreference(nextMode, true);
    });

    document.addEventListener('change', (event) => {
        const select = event.target?.closest?.('[data-auto-submit]');
        if (!select) return;
        const form = select.closest('form');
        if (!form) return;
        if (typeof form.requestSubmit === 'function') {
            form.requestSubmit();
        } else {
            form.submit();
        }
    });
})();
