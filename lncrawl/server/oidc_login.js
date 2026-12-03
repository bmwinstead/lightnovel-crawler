// The web UI is a prebuilt app from the lncrawl-web repo. The server adds this script to
// its index.html to show the OIDC sign-in button on the login page.
(function () {
  fetch("/api/auth/oidc/config")
    .then(function (response) {
      return response.json();
    })
    .then(function (config) {
      if (!config.enabled) return;
      function addButton() {
        var password = document.querySelector('input[autocomplete="current-password"]');
        var form = password && password.closest("form");
        if (!form || form.querySelector("[data-oidc-login]")) return;
        var other = form.querySelector('button[type="button"].ant-btn');
        var link = document.createElement("a");
        link.href = "/api/auth/oidc/login";
        link.setAttribute("data-oidc-login", "");
        link.className = other ? other.className : "";
        link.style.marginTop = "12px";
        link.textContent = config.button_label;
        form.insertBefore(link, form.querySelector(".ant-divider"));
      }
      new MutationObserver(addButton).observe(document.documentElement, {
        childList: true,
        subtree: true,
      });
      addButton();
    })
    .catch(function () {});
})();
