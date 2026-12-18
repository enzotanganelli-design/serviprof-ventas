"use strict";
/* Guarda la app y el catalogo en el celular. Con internet trae la version nueva;
   sin internet (o si tarda mas de 3 segundos) usa la guardada. */
const CACHE = "serviprof-v12";
const ARCHIVOS = ["./", "index.html", "estilos.css", "app.js", "lib/zxing.min.js", "manifest.webmanifest",
  "img/logo.jpg", "img/logo-etiqueta.png", "img/icono-192.png", "img/icono-512.png", "datos/catalogo.json", "datos/equipos.json"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ARCHIVOS.map((a) => new Request(a, { cache: "reload" })))).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys()
    .then((claves) => Promise.all(claves.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin) return;
  // "?revisar": la app pregunta si hay precios nuevos, asi que solo vale lo que venga de internet
  if (url.searchParams.has("revisar")) {
    e.respondWith((async () => {
      const r = await fetch(e.request, { cache: "no-cache" });
      if (r.ok) await (await caches.open(CACHE)).put(url.origin + url.pathname, r.clone());
      return r;
    })());
    return;
  }
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    const red = fetch(e.request, { cache: "no-cache" }).then((r) => {
      if (r.ok) cache.put(e.request, r.clone());
      return r;
    });
    const guardado = await cache.match(e.request, { ignoreSearch: true });
    if (!guardado) return red;
    const espera = new Promise((ok) => setTimeout(() => ok(guardado), 3000));
    return Promise.race([red, espera]).then((r) => (r.ok ? r : guardado)).catch(() => guardado);
  })());
});
