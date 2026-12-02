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

// In-page preview: turn a base64 attachment into a Blob URL and open it.
// Active content types (HTML, SVG, XML, JS) are never opened inline in the
// app origin so an attachment cannot execute scripts with localStorage access.
window.rustTodoPreview = function (b64, mime, name) {
  try {
    var rawMime = String(mime || "application/octet-stream").toLowerCase().trim();
    var baseMime = rawMime.split(";")[0].trim();

    var isUnsafeActive =
      baseMime === "text/html" ||
      baseMime === "application/xhtml+xml" ||
      baseMime === "image/svg+xml" ||
      baseMime === "application/xml" ||
      baseMime === "text/xml" ||
      baseMime === "application/javascript" ||
      baseMime === "text/javascript";

    var safeMime = isUnsafeActive
      ? "application/octet-stream"
      : /^text\//.test(baseMime)
        ? "text/plain;charset=utf-8"
        : baseMime || "application/octet-stream";

    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    var blob = new Blob([bytes], { type: safeMime });
    var url = URL.createObjectURL(blob);

    var previewable =
      !isUnsafeActive &&
      (/^image\/(png|jpeg|jpg|gif|webp|avif|bmp|ico)$/.test(baseMime) ||
        /^video\//.test(baseMime) ||
        /^audio\//.test(baseMime) ||
        /^text\//.test(baseMime) ||
        baseMime === "application/pdf" ||
        baseMime === "application/json");

    if (previewable) {
      var win = window.open(url, "_blank", "noopener,noreferrer");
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

// Save a text file (used by the backup export). Blob + anchor, so no
// server round-trip and nothing to clean up beyond the object URL.
window.rustTodoDownload = function (name, text) {
  try {
    var blob = new Blob([text], { type: "application/json" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = name || "backup.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 30000);
  } catch (e) {
    console.error("[rust-todo] download failed:", e);
  }
};

// Draw the pairing QR. The library is vendored (pwa/qrcode.js) because the
// CSP allows no CDN, and it exposes a browser global rather than an export.
window.rustTodoQr = function (text, canvasId, attempt) {
  attempt = attempt || 0;
  var canvas = document.getElementById(canvasId);
  if (!canvas) {
    // The WASM may not have mounted yet; retry briefly rather than fail.
    if (attempt < 20) {
      setTimeout(function () {
        window.rustTodoQr(text, canvasId, attempt + 1);
      }, 150);
    }
    return;
  }
  try {
    if (typeof qrcode !== "function") {
      console.warn("[rust-todo] qr library missing");
      return;
    }
    var qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    var count = qr.getModuleCount();
    var size = canvas.width;
    var quiet = 4;
    var cell = Math.max(1, Math.floor(size / (count + quiet * 2)));
    var span = cell * count;
    var offset = Math.floor((size - span) / 2);
    var ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = "#111111";
    for (var r = 0; r < count; r++) {
      for (var c = 0; c < count; c++) {
        if (qr.isDark(r, c)) {
          ctx.fillRect(offset + c * cell, offset + r * cell, cell, cell);
        }
      }
    }
  } catch (e) {
    console.error("[rust-todo] qr render failed:", e);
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
