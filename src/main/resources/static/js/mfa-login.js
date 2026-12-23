(function () {
    "use strict";

    function initMfaLogin() {
        var form = document.querySelector("[data-mfa-form]");
        if (!form || form.dataset.mfaBound === "true") {
            return;
        }
        form.dataset.mfaBound = "true";

        var otpGroup = form.querySelector("[data-mfa-otp-group]");
        var recoveryGroup = form.querySelector("[data-mfa-recovery-group]");
        var otpInput = otpGroup ? otpGroup.querySelector("input[name='code']") : null;
        var otpRoot = otpGroup ? otpGroup.querySelector(".input-otp") : null;
        var recoveryInput = recoveryGroup ? recoveryGroup.querySelector("input[name='code']") : null;
        var toggleBtn = form.querySelector("[data-mfa-mode-toggle]");

        if (!otpGroup || !recoveryGroup || !otpInput || !recoveryInput || !toggleBtn) {
            return;
        }

        function setMode(mode) {
            var isRecovery = mode === "recovery";
            otpGroup.classList.toggle("hidden", isRecovery);
            recoveryGroup.classList.toggle("hidden", !isRecovery);

            otpInput.disabled = isRecovery;
            otpInput.required = !isRecovery;
            recoveryInput.disabled = !isRecovery;
            recoveryInput.required = isRecovery;

            if (isRecovery) {
                otpInput.value = "";
                if (otpRoot && typeof otpRoot.refresh === "function") {
                    otpRoot.refresh();
                }
                toggleBtn.textContent = toggleBtn.dataset.labelOtp || "Use authenticator code";
                recoveryInput.focus();
            } else {
                recoveryInput.value = "";
                toggleBtn.textContent = toggleBtn.dataset.labelRecovery || "Use a recovery code";
                if (otpRoot && typeof otpRoot.refresh === "function") {
                    otpRoot.refresh();
                }
                otpInput.focus();
            }
        }

        toggleBtn.addEventListener("click", function () {
            var currentlyRecovery = !recoveryGroup.classList.contains("hidden");
            setMode(currentlyRecovery ? "otp" : "recovery");
        });

        otpInput.addEventListener("paste", function (event) {
            if (!event.clipboardData || otpInput.disabled || otpInput.readOnly) {
                return;
            }
            var raw = event.clipboardData.getData("text/plain") || "";
            var digits = raw.replace(/\D/g, "");
            if (!digits) {
                event.preventDefault();
                return;
            }
            event.preventDefault();
            var start = typeof otpInput.selectionStart === "number" ? otpInput.selectionStart : otpInput.value.length;
            var end = typeof otpInput.selectionEnd === "number" ? otpInput.selectionEnd : otpInput.value.length;
            var maxLen = otpInput.maxLength > 0 ? otpInput.maxLength : 6;
            var next = (otpInput.value.slice(0, start) + digits + otpInput.value.slice(end)).slice(0, maxLen);
            otpInput.value = next;
            var caret = Math.min(next.length, maxLen);
            otpInput.setSelectionRange(caret, caret);
            otpInput.dispatchEvent(new Event("input", { bubbles: true }));
        });
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initMfaLogin);
    } else {
        initMfaLogin();
    }
})();
