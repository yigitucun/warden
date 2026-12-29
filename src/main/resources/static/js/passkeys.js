(function () {
    "use strict";

    function base64UrlToBuffer(base64Url) {
        var padded = base64Url.replace(/-/g, "+").replace(/_/g, "/");
        while (padded.length % 4 !== 0) {
            padded += "=";
        }
        var binary = window.atob(padded);
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function bufferToBase64Url(buffer) {
        var bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
        var binary = "";
        for (var i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return window.btoa(binary)
            .replace(/\+/g, "-")
            .replace(/\//g, "_")
            .replace(/=+$/g, "");
    }

    function isWebAuthnSupported() {
        return Boolean(
            window.isSecureContext &&
            typeof window.PublicKeyCredential === "function" &&
            navigator.credentials &&
            typeof navigator.credentials.create === "function" &&
            typeof navigator.credentials.get === "function"
        );
    }

    function isSafeRedirectUrl(url) {
        if (typeof url !== "string" || url.length === 0) {
            return false;
        }
        if (url.charAt(0) === "/") {
            return url.length === 1 || url.charAt(1) !== "/";
        }
        try {
            var parsed = new URL(url, window.location.origin);
            return parsed.protocol === "http:" || parsed.protocol === "https:";
        } catch (_) {
            return false;
        }
    }

    function getCsrfHeaders() {
        var headers = {};
        var tokenMeta = document.querySelector('meta[name="_csrf"]');
        var headerMeta = document.querySelector('meta[name="_csrf_header"]');
        if (tokenMeta && tokenMeta.content) {
            var headerName = (headerMeta && headerMeta.content) ? headerMeta.content : "X-CSRF-TOKEN";
            headers[headerName] = tokenMeta.content;
            return headers;
        }
        var csrfInput = document.querySelector('input[name="_csrf"]');
        if (csrfInput && csrfInput.value) {
            headers["X-CSRF-TOKEN"] = csrfInput.value;
        }
        return headers;
    }

    function showFeedback(container, message, isError) {
        if (!container) {
            return;
        }
        container.replaceChildren();
        if (!message) {
            container.classList.add("hidden");
            return;
        }
        var alertDiv = document.createElement("div");
        alertDiv.setAttribute("role", isError ? "alert" : "status");
        alertDiv.className = "alert";
        if (isError) {
            alertDiv.setAttribute("data-variant", "destructive");
        }
        var section = document.createElement("section");
        section.textContent = message;
        alertDiv.appendChild(section);
        container.appendChild(alertDiv);
        container.classList.remove("hidden");
    }

    function prepareCreationOptions(options) {
        var publicKey = Object.assign({}, options);
        publicKey.challenge = base64UrlToBuffer(options.challenge);
        publicKey.user = Object.assign({}, options.user, {
            id: base64UrlToBuffer(options.user.id)
        });
        if (Array.isArray(options.excludeCredentials)) {
            publicKey.excludeCredentials = options.excludeCredentials.map(function (cred) {
                return Object.assign({}, cred, {
                    id: base64UrlToBuffer(cred.id)
                });
            });
        }
        return publicKey;
    }

    function prepareRequestOptions(options) {
        var publicKey = Object.assign({}, options);
        publicKey.challenge = base64UrlToBuffer(options.challenge);
        if (Array.isArray(options.allowCredentials)) {
            publicKey.allowCredentials = options.allowCredentials.map(function (cred) {
                return Object.assign({}, cred, {
                    id: base64UrlToBuffer(cred.id)
                });
            });
        }
        return publicKey;
    }

    function serializeRegistrationCredential(credential) {
        var response = credential.response;
        var transports = typeof response.getTransports === "function" ? response.getTransports() : [];
        return {
            id: credential.id,
            rawId: bufferToBase64Url(credential.rawId),
            type: credential.type,
            response: {
                clientDataJSON: bufferToBase64Url(response.clientDataJSON),
                attestationObject: bufferToBase64Url(response.attestationObject),
                transports: transports
            },
            clientExtensionResults: typeof credential.getClientExtensionResults === "function"
                ? credential.getClientExtensionResults()
                : {}
        };
    }

    function serializeAuthenticationCredential(credential) {
        var response = credential.response;
        var serializedResponse = {
            clientDataJSON: bufferToBase64Url(response.clientDataJSON),
            authenticatorData: bufferToBase64Url(response.authenticatorData),
            signature: bufferToBase64Url(response.signature)
        };
        if (response.userHandle) {
            serializedResponse.userHandle = bufferToBase64Url(response.userHandle);
        }
        return {
            id: credential.id,
            rawId: bufferToBase64Url(credential.rawId),
            type: credential.type,
            response: serializedResponse,
            clientExtensionResults: typeof credential.getClientExtensionResults === "function"
                ? credential.getClientExtensionResults()
                : {}
        };
    }

    function initLoginPasskey() {
        var root = document.querySelector("[data-passkey-login]");
        if (!root || root.dataset.passkeyBound === "true") {
            return;
        }
        root.dataset.passkeyBound = "true";
        var btn = root.querySelector("[data-passkey-login-btn]");
        var feedback = root.querySelector("[data-passkey-feedback]");
        if (!btn) {
            return;
        }

        if (!isWebAuthnSupported()) {
            btn.disabled = true;
            showFeedback(feedback, root.dataset.msgUnsupported || "Passkeys are not supported in this browser.", true);
            return;
        }

        btn.addEventListener("click", async function () {
            var optionsUrl = root.dataset.optionsUrl;
            var verifyUrl = root.dataset.verifyUrl;
            var rd = root.dataset.forwardAuthRd || "";
            if (!rd) {
                var rdInput = document.querySelector('input[name="rd"]');
                if (rdInput && rdInput.value) {
                    rd = rdInput.value;
                }
            }

            btn.disabled = true;
            showFeedback(feedback, "", false);

            try {
                var optHeaders = Object.assign({ "Content-Type": "application/json", "Accept": "application/json" }, getCsrfHeaders());
                var optResponse = await fetch(optionsUrl, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: optHeaders,
                    body: JSON.stringify({})
                });

                if (optResponse.status === 429) {
                    showFeedback(feedback, root.dataset.msgRateLimit || "Too many attempts. Please try again later.", true);
                    return;
                }
                if (!optResponse.ok) {
                    showFeedback(feedback, root.dataset.msgFailed || "Passkey sign-in failed.", true);
                    return;
                }

                var options = await optResponse.json();
                var credential = await navigator.credentials.get({
                    publicKey: prepareRequestOptions(options)
                });
                if (!credential) {
                    showFeedback(feedback, root.dataset.msgCancelled || "Passkey request was cancelled.", true);
                    return;
                }

                var verifyTarget = verifyUrl;
                if (rd) {
                    verifyTarget += (verifyUrl.indexOf("?") >= 0 ? "&" : "?") + "rd=" + encodeURIComponent(rd);
                }

                var verifyHeaders = Object.assign({ "Content-Type": "application/json", "Accept": "application/json" }, getCsrfHeaders());
                var payload = { credential: serializeAuthenticationCredential(credential) };
                if (rd) {
                    payload.rd = rd;
                }

                var verifyResponse = await fetch(verifyTarget, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: verifyHeaders,
                    body: JSON.stringify(payload)
                });

                if (verifyResponse.status === 429) {
                    showFeedback(feedback, root.dataset.msgRateLimit || "Too many attempts. Please try again later.", true);
                    return;
                }
                if (!verifyResponse.ok) {
                    try {
                        var errData = await verifyResponse.json();
                        if (errData && isSafeRedirectUrl(errData.redirectUrl)) {
                            window.location.assign(errData.redirectUrl);
                            return;
                        }
                    } catch (_) {
                        // ignore non-JSON body
                    }
                    showFeedback(feedback, root.dataset.msgFailed || "Passkey sign-in failed.", true);
                    return;
                }

                var result = await verifyResponse.json();
                if (result && isSafeRedirectUrl(result.redirectUrl)) {
                    window.location.assign(result.redirectUrl);
                } else {
                    window.location.assign("/");
                }
            } catch (err) {
                if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
                    showFeedback(feedback, root.dataset.msgCancelled || "Passkey request was cancelled.", true);
                } else {
                    showFeedback(feedback, root.dataset.msgFailed || "Passkey sign-in failed.", true);
                }
            } finally {
                btn.disabled = false;
            }
        });
    }

    function initAccountPasskeys() {
        var root = document.querySelector("[data-passkey-account]");
        if (!root || root.dataset.passkeyBound === "true") {
            return;
        }
        root.dataset.passkeyBound = "true";
        var feedback = root.querySelector("[data-passkey-feedback]");
        var registerForm = root.querySelector("[data-passkey-register-form]");
        var registerBtn = root.querySelector("[data-passkey-register-btn]");
        var labelInput = root.querySelector("[data-passkey-label-input]");

        if (registerBtn && !isWebAuthnSupported()) {
            registerBtn.disabled = true;
            showFeedback(feedback, root.dataset.msgUnsupported || "Passkeys are not supported in this browser.", true);
        }

        if (registerForm && registerBtn && isWebAuthnSupported()) {
            registerForm.addEventListener("submit", async function (event) {
                event.preventDefault();
                var optionsUrl = root.dataset.optionsUrl;
                var registerUrl = root.dataset.registerUrl;
                var label = labelInput ? labelInput.value.trim() : "";

                registerBtn.disabled = true;
                showFeedback(feedback, "", false);

                try {
                    var optHeaders = Object.assign({ "Accept": "application/json" }, getCsrfHeaders());
                    var optResponse = await fetch(optionsUrl, {
                        method: "POST",
                        credentials: "same-origin",
                        headers: optHeaders
                    });

                    if (!optResponse.ok) {
                        var optErr = await readErrorMessage(optResponse);
                        showFeedback(feedback, optErr || root.dataset.msgRegisterFailed || "Failed to register passkey.", true);
                        return;
                    }

                    var options = await optResponse.json();
                    var credential = await navigator.credentials.create({
                        publicKey: prepareCreationOptions(options)
                    });
                    if (!credential) {
                        showFeedback(feedback, root.dataset.msgCancelled || "Passkey registration was cancelled.", true);
                        return;
                    }

                    var regHeaders = Object.assign({ "Content-Type": "application/json", "Accept": "application/json" }, getCsrfHeaders());
                    var body = { credential: serializeRegistrationCredential(credential) };
                    if (label) {
                        body.label = label;
                    }

                    var regResponse = await fetch(registerUrl, {
                        method: "POST",
                        credentials: "same-origin",
                        headers: regHeaders,
                        body: JSON.stringify(body)
                    });

                    if (!regResponse.ok) {
                        var regErr = await readErrorMessage(regResponse);
                        showFeedback(feedback, regErr || root.dataset.msgRegisterFailed || "Failed to register passkey.", true);
                        return;
                    }

                    window.location.reload();
                } catch (err) {
                    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
                        showFeedback(feedback, root.dataset.msgCancelled || "Passkey registration was cancelled.", true);
                    } else if (err && err.name === "InvalidStateError") {
                        showFeedback(feedback, root.dataset.msgAlreadyRegistered || "This passkey is already registered.", true);
                    } else {
                        showFeedback(feedback, root.dataset.msgRegisterFailed || "Failed to register passkey.", true);
                    }
                } finally {
                    registerBtn.disabled = false;
                }
            });
        }

        root.addEventListener("click", function (event) {
            var toggleBtn = event.target && event.target.closest ? event.target.closest("[data-passkey-rename-toggle]") : null;
            if (toggleBtn) {
                var item = toggleBtn.closest("[data-passkey-item]");
                if (item) {
                    var form = item.querySelector("[data-passkey-rename-form]");
                    if (form) {
                        form.classList.toggle("hidden");
                        var input = form.querySelector('input[name="label"]');
                        if (input && !form.classList.contains("hidden")) {
                            input.focus();
                        }
                    }
                }
                return;
            }

            var cancelBtn = event.target && event.target.closest ? event.target.closest("[data-passkey-rename-cancel]") : null;
            if (cancelBtn) {
                var renameForm = cancelBtn.closest("[data-passkey-rename-form]");
                if (renameForm) {
                    renameForm.classList.add("hidden");
                }
                return;
            }

            var deleteBtn = event.target && event.target.closest ? event.target.closest("[data-passkey-delete-btn]") : null;
            if (deleteBtn) {
                var deleteUrl = deleteBtn.dataset.deleteUrl;
                var confirmMsg = deleteBtn.dataset.confirmMessage || "Remove this passkey?";
                var itemEl = deleteBtn.closest("[data-passkey-item]");
                performConfirmedAction(deleteBtn.dataset.confirmTitle, confirmMsg, deleteBtn.dataset.confirmAction, async function () {
                    deleteBtn.disabled = true;
                    showFeedback(feedback, "", false);
                    try {
                        var headers = Object.assign({ "Accept": "application/json" }, getCsrfHeaders());
                        var resp = await fetch(deleteUrl, {
                            method: "DELETE",
                            credentials: "same-origin",
                            headers: headers
                        });
                        if (resp.status === 204 || resp.ok) {
                            if (itemEl) {
                                itemEl.remove();
                            }
                            var remaining = root.querySelectorAll("[data-passkey-item]").length;
                            var emptyEl = root.querySelector("[data-passkey-empty]");
                            if (remaining === 0 && emptyEl) {
                                emptyEl.classList.remove("hidden");
                            }
                            showFeedback(feedback, root.dataset.msgDeleted || "Passkey removed.", false);
                        } else if (resp.status === 409) {
                            showFeedback(feedback, root.dataset.msgLastMfa || "Cannot remove your last passkey while MFA is required.", true);
                        } else {
                            var errMsg = await readErrorMessage(resp);
                            showFeedback(feedback, errMsg || root.dataset.msgDeleteFailed || "Failed to remove passkey.", true);
                        }
                    } catch (_) {
                        showFeedback(feedback, root.dataset.msgDeleteFailed || "Failed to remove passkey.", true);
                    } finally {
                        deleteBtn.disabled = false;
                    }
                });
            }
        });

        root.addEventListener("submit", async function (event) {
            var renameForm = event.target && event.target.closest ? event.target.closest("[data-passkey-rename-form]") : null;
            if (!renameForm) {
                return;
            }
            event.preventDefault();
            var patchUrl = renameForm.dataset.renameUrl;
            var input = renameForm.querySelector('input[name="label"]');
            var submitBtn = renameForm.querySelector('button[type="submit"]');
            var newLabel = input ? input.value.trim() : "";

            if (submitBtn) {
                submitBtn.disabled = true;
            }
            showFeedback(feedback, "", false);

            try {
                var headers = Object.assign({ "Content-Type": "application/json", "Accept": "application/json" }, getCsrfHeaders());
                var resp = await fetch(patchUrl, {
                    method: "PATCH",
                    credentials: "same-origin",
                    headers: headers,
                    body: JSON.stringify({ label: newLabel })
                });
                if (!resp.ok) {
                    var errMsg = await readErrorMessage(resp);
                    showFeedback(feedback, errMsg || root.dataset.msgRenameFailed || "Failed to rename passkey.", true);
                    return;
                }
                var updated = await resp.json();
                var item = renameForm.closest("[data-passkey-item]");
                if (item) {
                    var labelEl = item.querySelector("[data-passkey-label-text]");
                    if (labelEl) {
                        labelEl.textContent = (updated && updated.label) ? updated.label : (root.dataset.msgUntitled || "Passkey");
                    }
                }
                renameForm.classList.add("hidden");
                showFeedback(feedback, root.dataset.msgRenamed || "Passkey renamed.", false);
            } catch (_) {
                showFeedback(feedback, root.dataset.msgRenameFailed || "Failed to rename passkey.", true);
            } finally {
                if (submitBtn) {
                    submitBtn.disabled = false;
                }
            }
        });
    }

    function initAdminPasskeys() {
        var root = document.querySelector("[data-admin-passkeys]");
        if (!root || root.dataset.passkeyBound === "true") {
            return;
        }
        root.dataset.passkeyBound = "true";
        var feedback = root.querySelector("[data-passkey-feedback]");

        root.addEventListener("click", function (event) {
            var deleteBtn = event.target && event.target.closest ? event.target.closest("[data-admin-passkey-delete]") : null;
            if (!deleteBtn) {
                return;
            }
            var deleteUrl = deleteBtn.dataset.deleteUrl;
            var itemEl = deleteBtn.closest("[data-passkey-item]");
            performConfirmedAction(
                deleteBtn.dataset.confirmTitle,
                deleteBtn.dataset.confirmMessage || "Remove this passkey?",
                deleteBtn.dataset.confirmAction,
                async function () {
                    deleteBtn.disabled = true;
                    showFeedback(feedback, "", false);
                    try {
                        var headers = Object.assign({ "Accept": "application/json" }, getCsrfHeaders());
                        var resp = await fetch(deleteUrl, {
                            method: "DELETE",
                            credentials: "same-origin",
                            headers: headers
                        });
                        if (resp.status === 204 || resp.ok) {
                            if (itemEl) {
                                itemEl.remove();
                            }
                            var remaining = root.querySelectorAll("[data-passkey-item]").length;
                            var emptyEl = root.querySelector("[data-passkey-empty]");
                            if (remaining === 0 && emptyEl) {
                                emptyEl.classList.remove("hidden");
                            }
                            showFeedback(feedback, root.dataset.msgDeleted || "Passkey removed.", false);
                        } else {
                            var errMsg = await readErrorMessage(resp);
                            showFeedback(feedback, errMsg || root.dataset.msgDeleteFailed || "Failed to remove passkey.", true);
                        }
                    } catch (_) {
                        showFeedback(feedback, root.dataset.msgDeleteFailed || "Failed to remove passkey.", true);
                    } finally {
                        deleteBtn.disabled = false;
                    }
                }
            );
        });
    }

    function performConfirmedAction(title, message, confirmLabel, onConfirm) {
        if (typeof window.wardenOpenConfirmDialog === "function") {
            window.wardenOpenConfirmDialog({
                title: title,
                message: message,
                confirmLabel: confirmLabel,
                onConfirm: onConfirm
            });
            return;
        }
        if (window.confirm(message)) {
            onConfirm();
        }
    }

    async function readErrorMessage(response) {
        try {
            var data = await response.json();
            if (data && typeof data.message === "string" && data.message.length > 0) {
                return data.message;
            }
        } catch (_) {
            // ignore non-JSON body
        }
        return "";
    }

    function initMfaWebAuthn() {
        var root = document.querySelector("[data-mfa-webauthn]");
        if (!root || root.dataset.passkeyBound === "true") {
            return;
        }
        root.dataset.passkeyBound = "true";
        var btn = root.querySelector("[data-mfa-webauthn-btn]");
        var feedback = root.querySelector("[data-passkey-feedback]");
        var trustCheckbox = root.querySelector("[data-mfa-trust-device]");
        if (!btn) {
            return;
        }

        if (!isWebAuthnSupported()) {
            btn.disabled = true;
            showFeedback(feedback, root.dataset.msgUnsupported || "Passkeys are not supported in this browser.", true);
            return;
        }

        btn.addEventListener("click", async function () {
            var optionsUrl = root.dataset.optionsUrl;
            var verifyUrl = root.dataset.verifyUrl;
            var trustDevice = Boolean(trustCheckbox && trustCheckbox.checked);

            btn.disabled = true;
            showFeedback(feedback, "", false);

            try {
                var optHeaders = Object.assign({ "Content-Type": "application/json", "Accept": "application/json" }, getCsrfHeaders());
                var optResponse = await fetch(optionsUrl, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: optHeaders,
                    body: JSON.stringify({})
                });

                if (optResponse.status === 429) {
                    showFeedback(feedback, root.dataset.msgRateLimit || "Too many attempts. Please try again later.", true);
                    return;
                }
                if (!optResponse.ok) {
                    showFeedback(feedback, root.dataset.msgFailed || "Security key verification failed.", true);
                    return;
                }

                var options = await optResponse.json();
                var credential = await navigator.credentials.get({
                    publicKey: prepareRequestOptions(options)
                });
                if (!credential) {
                    showFeedback(feedback, root.dataset.msgCancelled || "Security key request was cancelled.", true);
                    return;
                }

                var verifyHeaders = Object.assign({ "Content-Type": "application/json", "Accept": "application/json" }, getCsrfHeaders());
                var verifyResponse = await fetch(verifyUrl, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: verifyHeaders,
                    body: JSON.stringify({
                        credential: serializeAuthenticationCredential(credential),
                        trustDevice: trustDevice
                    })
                });

                if (verifyResponse.status === 429) {
                    showFeedback(feedback, root.dataset.msgRateLimit || "Too many attempts. Please try again later.", true);
                    return;
                }
                if (!verifyResponse.ok) {
                    showFeedback(feedback, root.dataset.msgFailed || "Security key verification failed.", true);
                    return;
                }

                var result = await verifyResponse.json();
                if (result && isSafeRedirectUrl(result.redirectUrl)) {
                    window.location.assign(result.redirectUrl);
                } else {
                    window.location.assign("/");
                }
            } catch (err) {
                if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
                    showFeedback(feedback, root.dataset.msgCancelled || "Security key request was cancelled.", true);
                } else {
                    showFeedback(feedback, root.dataset.msgFailed || "Security key verification failed.", true);
                }
            } finally {
                btn.disabled = false;
            }
        });
    }

    function initAll() {
        initLoginPasskey();
        initMfaWebAuthn();
        initAccountPasskeys();
        initAdminPasskeys();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initAll);
    } else {
        initAll();
    }
    document.addEventListener("htmx:afterSwap", initAll);
})();
