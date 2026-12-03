// Cross-origin isolation for the browser installer on getting-started.html.
//
// The installer's WebAssembly module uses threads, which need
// SharedArrayBuffer, which browsers only allow on a cross-origin isolated
// page. GitHub Pages cannot send the COOP/COEP headers that turn isolation on,
// so this worker adds them to the pages it controls. installer.js registers it
// at the docs root because service worker scopes are directory based. The
// fetch handler adds headers only to getting-started.html.
//
// Copied to the site root by html_extra_path in conf.py: a worker can only
// control pages at or below its own directory.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.cache === "only-if-cached" && request.mode !== "same-origin") return;
  if (request.mode === "navigate" && !new URL(request.url).pathname.endsWith("/getting-started.html")) return;
  // The page itself and its worker scripts (the module's threads) both need
  // the headers; other resources pass through untouched.
  if (request.mode !== "navigate" && request.destination !== "worker") return;
  event.respondWith(
    fetch(request).then((response) => {
      if (response.status === 0) return response;
      const headers = new Headers(response.headers);
      headers.set("Cross-Origin-Opener-Policy", "same-origin");
      // credentialless (not require-corp) so cross-origin scripts such as the
      // bridge flasher's esptool-js still load without CORP headers.
      headers.set("Cross-Origin-Embedder-Policy", "credentialless");
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    }),
  );
});
