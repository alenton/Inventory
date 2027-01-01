(function () {
  "use strict";

  document.querySelectorAll("[data-toggle-password]").forEach(function (button) {
    button.addEventListener("click", function () {
      var targetId = button.getAttribute("data-toggle-password");
      var input = targetId ? document.getElementById(targetId) : null;
      if (!input) {
        return;
      }
      var isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      button.textContent = isHidden ? "Hide" : "Show";
      button.setAttribute("aria-pressed", isHidden ? "true" : "false");
    });
  });

  var newPasswordInput = document.getElementById("new_password");
  var confirmPasswordInput = document.getElementById("confirm_password");
  var matchHint = document.getElementById("password-match-hint");

  if (newPasswordInput && confirmPasswordInput && matchHint) {
    var updateMatchState = function () {
      var newVal = newPasswordInput.value;
      var confirmVal = confirmPasswordInput.value;

      if (!confirmVal) {
        matchHint.textContent = "";
        matchHint.className = "form-hint";
        confirmPasswordInput.setCustomValidity("");
        return;
      }

      if (newVal === confirmVal) {
        matchHint.textContent = "Passwords match.";
        matchHint.className = "form-hint is-ok";
        confirmPasswordInput.setCustomValidity("");
      } else {
        matchHint.textContent = "Passwords do not match.";
        matchHint.className = "form-hint is-error";
        confirmPasswordInput.setCustomValidity("Passwords do not match.");
      }
    };

    newPasswordInput.addEventListener("input", updateMatchState);
    confirmPasswordInput.addEventListener("input", updateMatchState);
  }
})();
