(function () {
  "use strict";

  // 1. Live password consistency check on the account registration form
  var passwordInput = document.getElementById("password");
  var confirmInput = document.getElementById("password_confirm");
  var mismatchMsg = document.getElementById("password-match-error");

  if (passwordInput && confirmInput && mismatchMsg) {
    var form = confirmInput.form;

    var checkPasswordMatch = function (forceShow) {
      var pw = passwordInput.value;
      var confirm = confirmInput.value;
      var mismatch = (forceShow || confirm.length > 0) && pw !== confirm;

      if (mismatch) {
        confirmInput.setCustomValidity("Passwords do not match.");
        mismatchMsg.hidden = false;
      } else {
        confirmInput.setCustomValidity("");
        mismatchMsg.hidden = true;
      }
      return !mismatch;
    };

    passwordInput.addEventListener("input", function () {
      checkPasswordMatch(false);
    });
    confirmInput.addEventListener("input", function () {
      checkPasswordMatch(false);
    });
    confirmInput.addEventListener("blur", function () {
      checkPasswordMatch(false);
    });

    if (form) {
      form.addEventListener("submit", function (event) {
        if (!checkPasswordMatch(true)) {
          event.preventDefault();
          confirmInput.reportValidity();
        }
      });
    }
  }

  // 2. Copy-to-clipboard button on the created invite URL page
  var copyBtn = document.getElementById("copy-invite-btn");
  var urlInput = document.getElementById("invite_url");
  var copyStatus = document.getElementById("copy-status");

  if (copyBtn && urlInput) {
    var resetTimer = null;

    var showCopied = function (ok) {
      if (resetTimer) {
        window.clearTimeout(resetTimer);
      }
      copyBtn.textContent = ok ? "Copied!" : "Copy failed";
      if (copyStatus) {
        copyStatus.textContent = ok
          ? "Invite URL copied to clipboard."
          : "Could not copy automatically. Please select and copy the URL manually.";
      }
      resetTimer = window.setTimeout(function () {
        copyBtn.textContent = "Copy";
      }, 2000);
    };

    var fallbackCopy = function () {
      urlInput.focus();
      urlInput.select();
      urlInput.setSelectionRange(0, urlInput.value.length);
      try {
        showCopied(document.execCommand("copy"));
      } catch (_err) {
        showCopied(false);
      }
    };

    copyBtn.addEventListener("click", function () {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(urlInput.value).then(
          function () {
            showCopied(true);
          },
          function () {
            fallbackCopy();
          }
        );
      } else {
        fallbackCopy();
      }
    });
  }
})();
