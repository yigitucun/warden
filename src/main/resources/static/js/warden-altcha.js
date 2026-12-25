(() => {
    const BATCH_SIZE = 250;
    const encoder = new TextEncoder();

    function bytesToHex(buffer) {
        const bytes = new Uint8Array(buffer);
        let hex = '';
        for (let i = 0; i < bytes.length; i += 1) {
            hex += bytes[i].toString(16).padStart(2, '0');
        }
        return hex;
    }

    async function sha256Hex(text) {
        const digest = await window.crypto.subtle.digest('SHA-256', encoder.encode(text));
        return bytesToHex(digest);
    }

    function encodeBase64Json(obj) {
        const json = JSON.stringify(obj);
        const bytes = encoder.encode(json);
        let binary = '';
        for (let i = 0; i < bytes.length; i += 1) {
            binary += String.fromCharCode(bytes[i]);
        }
        return window.btoa(binary);
    }

    function yieldToBrowser() {
        return new Promise((resolve) => window.setTimeout(resolve, 0));
    }

    async function solveChallenge(challenge) {
        const max = Number(challenge.maxnumber) || 50000;
        const target = String(challenge.challenge || '').toLowerCase();
        const salt = String(challenge.salt || '');
        for (let n = 0; n <= max; n += 1) {
            const hash = await sha256Hex(salt + n);
            if (hash === target) {
                return {
                    algorithm: challenge.algorithm || 'SHA-256',
                    challenge: target,
                    number: n,
                    salt,
                    signature: String(challenge.signature || '')
                };
            }
            if (n > 0 && n % BATCH_SIZE === 0) {
                await yieldToBrowser();
            }
        }
        return null;
    }

    function createCheckIcon() {
        const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2.5');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('class', 'size-3.5 shrink-0');
        svg.setAttribute('aria-hidden', 'true');
        const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        path.setAttribute('d', 'M20 6 9 17l-5-5');
        svg.appendChild(path);
        return svg;
    }

    function createSpinnerIcon() {
        const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2.5');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('class', 'size-3.5 shrink-0 motion-safe:animate-spin');
        svg.setAttribute('aria-hidden', 'true');
        const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        path.setAttribute('d', 'M21 12a9 9 0 1 1-6.219-8.56');
        svg.appendChild(path);
        return svg;
    }

    function initWidget(root) {
        if (!root || root.dataset.altchaInitialized === 'true') {
            return;
        }
        root.dataset.altchaInitialized = 'true';

        const labelVerify = root.dataset.labelVerify || 'I am not a robot';
        const labelVerifying = root.dataset.labelVerifying || 'Verifying...';
        const labelVerified = root.dataset.labelVerified || 'Verified';
        const labelError = root.dataset.labelError || 'Verification failed. Click to retry.';
        const labelInsecure = root.dataset.labelInsecureContext ||
            'Browser verification requires HTTPS or http://localhost (Web Crypto API unavailable).';
        const challengeUrl = root.dataset.challengeUrl || '';

        const hiddenInput = document.createElement('input');
        hiddenInput.type = 'hidden';
        hiddenInput.name = 'altcha';
        hiddenInput.value = '';
        root.appendChild(hiddenInput);

        if (!window.crypto || !window.crypto.subtle) {
            const warn = document.createElement('div');
            warn.setAttribute('role', 'alert');
            warn.className = 'rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200';
            warn.textContent = labelInsecure;
            root.appendChild(warn);
            return;
        }

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.setAttribute('data-no-spinner', 'true');
        btn.className = 'flex w-full items-center justify-between gap-3 rounded-lg border border-border bg-background px-3.5 py-2.5 text-sm text-foreground transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';

        const left = document.createElement('span');
        left.className = 'flex items-center gap-2.5 min-w-0';

        const box = document.createElement('span');
        box.className = 'flex size-5 shrink-0 items-center justify-center rounded border border-input bg-background text-primary-foreground';

        const text = document.createElement('span');
        text.className = 'font-medium truncate';
        text.textContent = labelVerify;

        const tag = document.createElement('span');
        tag.className = 'text-[10px] font-medium uppercase tracking-wider text-muted-foreground shrink-0';
        tag.textContent = 'ALTCHA';

        left.appendChild(box);
        left.appendChild(text);
        btn.appendChild(left);
        btn.appendChild(tag);
        root.appendChild(btn);

        let solvePromise = null;
        let solved = false;
        let activeChallenge = null;

        try {
            if (root.dataset.altchaChallenge) {
                activeChallenge = JSON.parse(root.dataset.altchaChallenge);
            }
        } catch (_) {
            activeChallenge = null;
        }

        function setVisualState(state) {
            box.replaceChildren();
            if (state === 'verifying') {
                box.className = 'flex size-5 shrink-0 items-center justify-center rounded border border-input bg-muted text-foreground';
                box.appendChild(createSpinnerIcon());
                text.textContent = labelVerifying;
                btn.disabled = true;
            } else if (state === 'verified') {
                box.className = 'flex size-5 shrink-0 items-center justify-center rounded border border-green-600 bg-green-600 text-white';
                box.appendChild(createCheckIcon());
                text.textContent = labelVerified;
                btn.disabled = true;
            } else if (state === 'error') {
                box.className = 'flex size-5 shrink-0 items-center justify-center rounded border border-destructive bg-background text-destructive';
                text.textContent = labelError;
                btn.disabled = false;
            } else {
                box.className = 'flex size-5 shrink-0 items-center justify-center rounded border border-input bg-background text-foreground';
                text.textContent = labelVerify;
                btn.disabled = false;
            }
        }

        async function fetchChallenge() {
            if (!challengeUrl) {
                return null;
            }
            const resp = await window.fetch(challengeUrl, {
                credentials: 'same-origin',
                cache: 'no-store',
                headers: { Accept: 'application/json' }
            });
            if (!resp.ok) {
                return null;
            }
            return resp.json();
        }

        async function runVerification() {
            if (solved) {
                return true;
            }
            if (solvePromise) {
                return solvePromise;
            }
            solvePromise = (async () => {
                setVisualState('verifying');
                try {
                    let challenge = activeChallenge;
                    if (!challenge) {
                        challenge = await fetchChallenge();
                    }
                    activeChallenge = null;
                    if (!challenge) {
                        setVisualState('error');
                        return false;
                    }
                    const solution = await solveChallenge(challenge);
                    if (!solution) {
                        setVisualState('error');
                        return false;
                    }
                    hiddenInput.value = encodeBase64Json(solution);
                    solved = true;
                    setVisualState('verified');
                    return true;
                } catch (_) {
                    setVisualState('error');
                    return false;
                }
            })().finally(() => {
                solvePromise = null;
            });
            return solvePromise;
        }

        btn.addEventListener('click', () => {
            void runVerification();
        });

        const form = root.closest('form');
        if (form) {
            form.addEventListener('submit', async (event) => {
                if (solved && hiddenInput.value) {
                    return;
                }
                event.preventDefault();
                const ok = await runVerification();
                if (ok) {
                    if (typeof form.requestSubmit === 'function') {
                        form.requestSubmit();
                    } else {
                        form.submit();
                    }
                }
            });
        }
    }

    function initAll() {
        document.querySelectorAll('[data-warden-altcha="true"]').forEach(initWidget);
    }

    document.addEventListener('DOMContentLoaded', initAll);
    document.addEventListener('htmx:afterSwap', initAll);
})();
