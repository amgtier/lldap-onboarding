(function () {
  "use strict";

  var copyTextToClipboard = function (text, onDone) {
    var fallback = function () {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (_err) {
        ok = false;
      }
      document.body.removeChild(ta);
      onDone(ok);
    };

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(
        function () {
          onDone(true);
        },
        function () {
          fallback();
        }
      );
    } else {
      fallback();
    }
  };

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

    copyBtn.addEventListener("click", function () {
      copyTextToClipboard(urlInput.value, showCopied);
    });
  }

  // 3. Inline copy buttons ([data-copy-value]) in the post-signup setup guide
  var inlineCopyButtons = document.querySelectorAll("[data-copy-value]");
  Array.prototype.forEach.call(inlineCopyButtons, function (btn) {
    var originalLabel = btn.textContent;
    var timer = null;
    btn.addEventListener("click", function () {
      var val = btn.getAttribute("data-copy-value") || "";
      copyTextToClipboard(val, function (ok) {
        if (timer) {
          window.clearTimeout(timer);
        }
        btn.textContent = ok ? "已複製!" : "複製失敗";
        timer = window.setTimeout(function () {
          btn.textContent = originalLabel;
        }, 1800);
      });
    });
  });

  // 4. Staged post-signup setup wizard (success.html)
  var wizard = document.querySelector(".staged-wizard");
  if (wizard) {
    var panels = wizard.querySelectorAll("[data-stage-panel]");
    var indicators = wizard.querySelectorAll("[data-step-indicator]");
    var navButtons = wizard.querySelectorAll("[data-stage-go]");

    var activateStage = function (stageNum) {
      var target = String(stageNum);
      Array.prototype.forEach.call(panels, function (panel) {
        panel.hidden = panel.getAttribute("data-stage-panel") !== target;
      });
      Array.prototype.forEach.call(indicators, function (item) {
        var stepVal = Number(item.getAttribute("data-step-indicator"));
        var targetVal = Number(target);
        var btn = item.querySelector(".step-btn");
        item.classList.toggle("is-active", stepVal === targetVal);
        item.classList.toggle("is-done", stepVal < targetVal);
        if (btn) {
          if (stepVal === targetVal) {
            btn.setAttribute("aria-current", "step");
          } else {
            btn.removeAttribute("aria-current");
          }
        }
      });
    };

    Array.prototype.forEach.call(navButtons, function (btn) {
      btn.addEventListener("click", function () {
        var next = btn.getAttribute("data-stage-go");
        if (next) {
          activateStage(next);
          window.scrollTo({ top: 0, behavior: "smooth" });
        }
      });
    });

    activateStage(wizard.getAttribute("data-initial-stage") || "2");
  }
})();
