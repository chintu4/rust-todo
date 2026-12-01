// Service worker registration, kept in its own file so the CSP can stay
// strict: script-src 'self' with no 'unsafe-inline'.

// Error surfacing runs first and outside the service-worker guard, so nothing
// fails silently. securitypolicyviolation is the one that would have caught
// the blank page immediately.
window.addEventListener("error", function (e) {
  console.error(
    "[rust-todo] uncaught error:",
    e.message || e.error || "(no message)",
    e.filename ? e.filename + ":" + e.lineno : "",
  );
});

window.addEventListener("unhandledrejection", function (e) {
  console.error("[rust-todo] unhandled promise rejection:", e.reason);
});

document.addEventListener("securitypolicyviolation", function (e) {
  console.error(
    "[rust-todo] CSP blocked:",
    e.violatedDirective,
    e.blockedURI,
    e.sourceFile ? e.sourceFile + ":" + e.lineNumber : "",
  );
});

(function () {
  if (!("serviceWorker" in navigator)) return;

  window.addEventListener("load", function () {
    navigator.serviceWorker
      .register("/sw.js", { scope: "/" })
      .catch(function (err) {
        // Not fatal: the app works, it just won't run offline.
        console.warn("service worker registration failed", err);
      });
  });

  // Boot watchdog: a blank page is indistinguishable from a crash, so say
  // which one it is. Removes itself once the app mounts.
  window.addEventListener("load", function () {
    setTimeout(function () {
      var boot = document.getElementById("boot");
      if (!boot) return;
      if (document.querySelector(".app")) {
        boot.remove();
      } else {
        boot.textContent =
          "The app did not start. Open the console for the error.";
        boot.className = "boot-error";
      }
    }, 2500);
  });

  // When a new worker takes over, reload once so the page matches it.
  var reloading = false;
  navigator.serviceWorker.addEventListener("controllerchange", function () {
    if (reloading) return;
    reloading = true;
    window.location.reload();
  });
})();
