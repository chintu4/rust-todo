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

// In-page preview: turn a base64 attachment into a Blob URL and open it. The
// browser renders images, PDF, video, audio and text natively; anything else
// downloads instead of showing a broken tab.
window.rustTodoPreview = function (b64, mime, name) {
  try {
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    var blob = new Blob([bytes], { type: mime || "application/octet-stream" });
    var url = URL.createObjectURL(blob);

    var previewable =
      /^image\//.test(mime) ||
      /^video\//.test(mime) ||
      /^audio\//.test(mime) ||
      /^text\//.test(mime) ||
      mime === "application/pdf" ||
      mime === "application/json";

    if (previewable) {
      var win = window.open(url, "_blank");
      if (!win) {
        var a = document.createElement("a");
        a.href = url;
        a.download = name || "file";
        document.body.appendChild(a);
        a.click();
        a.remove();
      }
    } else {
      var d = document.createElement("a");
      d.href = url;
      d.download = name || "file";
      document.body.appendChild(d);
      d.click();
      d.remove();
    }
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 60000);
  } catch (e) {
    console.error("[rust-todo] preview failed:", e);
  }
};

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
