"use strict";
/* Serviprof Ventas: pantalla de venta que funciona sin luz ni internet.
   El catalogo viaja encriptado; cada celular se habilita con un codigo del administrador. */

const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

// ---------- almacenamiento ----------
function abrirDB() {
  return new Promise((ok, mal) => {
    const r = indexedDB.open("serviprof", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("claves");
    r.onsuccess = () => ok(r.result);
    r.onerror = () => mal(r.error);
  });
}
async function db(modo, fn) {
  const base = await abrirDB();
  return new Promise((ok, mal) => {
    const tx = base.transaction("claves", modo);
    const req = fn(tx.objectStore("claves"));
    tx.oncomplete = () => ok(req.result);
    tx.onerror = () => mal(tx.error);
  });
}
const leerClave = (k) => db("readonly", (s) => s.get(k));
const guardarClave = (k, v) => db("readwrite", (s) => s.put(v, k));
const borrarClave = (k) => db("readwrite", (s) => s.delete(k));

const leer = (k, def) => { try { return JSON.parse(localStorage.getItem(k)) ?? def; } catch { return def; } };
const escribir = (k, v) => localStorage.setItem(k, JSON.stringify(v));

// ---------- utilidades ----------
const deB64 = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const aB64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const aB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const plata = (n) => "$ " + Math.round(n).toLocaleString("es-AR");
const normal = (t) => String(t).normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();

function el(tag, attrs = {}, ...hijos) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k in e) e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...hijos.filter((h) => h !== null && h !== undefined && h !== false));
  return e;
}

let relojAviso;
function aviso(texto, ms = 2600) {
  const a = $("#aviso");
  a.textContent = texto;
  a.classList.add("visible");
  clearTimeout(relojAviso);
  relojAviso = setTimeout(() => a.classList.remove("visible"), ms);
}

async function copiar(texto) {
  try { await navigator.clipboard.writeText(texto); aviso("Copiado"); }
  catch { aviso("No se pudo copiar: mantené apretado el texto y copialo"); }
}
const porWhatsApp = (texto, tel = "") => window.open(`https://wa.me/${tel}?text=${encodeURIComponent(texto)}`, "_blank", "noopener");

// ---------- criptografia ----------
async function derivar(frase, sal, iteraciones) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(frase), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: sal, iterations: iteraciones },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}
const abrirSobre = (clave, sobre) => crypto.subtle.decrypt({ name: "AES-GCM", iv: deB64(sobre.iv) }, clave, deB64(sobre.datos));
const pedir = async (ruta, limite = 90000) => {
  // con tope de tiempo: una descarga colgada no puede trabar las revisiones siguientes
  const corte = new AbortController();
  const reloj = setTimeout(() => corte.abort(), limite);
  try {
    const r = await fetch(ruta, { cache: "no-cache", signal: corte.signal });
    if (!r.ok) throw new Error("No se pudo leer " + ruta);
    return await r.json();
  } finally { clearTimeout(reloj); }
};

const CURVA = { name: "ECDH", namedCurve: "P-256" };
async function parDelEquipo() {
  let par = await leerClave("par");
  if (!par) {
    par = await crypto.subtle.generateKey(CURVA, false, ["deriveKey"]);
    await guardarClave("par", par);
  }
  return par;
}
const codigoDe = async (par) => aB64url(await crypto.subtle.exportKey("raw", par.publicKey));
const compartida = (privada, publica, uso) =>
  crypto.subtle.deriveKey({ name: "ECDH", public: publica }, privada, { name: "AES-GCM", length: 256 }, false, [uso]);

async function secretoConClaveAdmin(claveAdmin) {
  const sobre = await pedir("datos/equipos.json");
  const clave = await derivar(claveAdmin, deB64(sobre.sal), sobre.iteraciones);
  return new Uint8Array(await abrirSobre(clave, sobre)); // falla si la clave esta mal
}

async function crearActivacion(secreto, codigoEquipo) {
  const destino = await crypto.subtle.importKey("raw", deB64(codigoEquipo), CURVA, false, []);
  const efimero = await crypto.subtle.generateKey(CURVA, false, ["deriveKey"]);
  const clave = await compartida(efimero.privateKey, destino, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cifrado = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, clave, secreto));
  const publica = new Uint8Array(await crypto.subtle.exportKey("raw", efimero.publicKey));
  const todo = new Uint8Array(publica.length + iv.length + cifrado.length);
  todo.set(publica, 0); todo.set(iv, publica.length); todo.set(cifrado, publica.length + iv.length);
  return aB64url(todo);
}

async function usarActivacion(codigo) {
  const todo = deB64(codigo.replace(/\s+/g, ""));
  const par = await parDelEquipo();
  const efimera = await crypto.subtle.importKey("raw", todo.slice(0, 65), CURVA, false, []);
  const clave = await compartida(par.privateKey, efimera, "decrypt");
  const secreto = await crypto.subtle.decrypt({ name: "AES-GCM", iv: todo.slice(65, 77) }, clave, todo.slice(77));
  await guardarClave("secreto", aB64(secreto));
}

// ---------- pantallas de entrada ----------
function mostrar(id) {
  for (const s of ["#pantalla-activar", "#pantalla-ingreso", "#app"]) $(s).hidden = s !== id;
}

// La sesion de administrador (la unica que ve "Equipos") se abre con su clave y dura hasta cerrar sesion
let esAdmin = false;
const marcarAdmin = async (si) => {
  esAdmin = si;
  if (si) await guardarClave("admin", true);
  else await borrarClave("admin");
};

async function arrancar() {
  if (navigator.serviceWorker) {
    vigilarVersion();
    navigator.serviceWorker.register("sw.js").catch(() => {});
  }
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist();
  esAdmin = !!(await leerClave("admin"));
  if (!(await leerClave("secreto"))) {
    $("#codigo-equipo").value = await codigoDe(await parDelEquipo());
    $("#aviso-iphone").hidden = !(/iPhone|iPad/.test(navigator.userAgent) && !navigator.standalone);
    return mostrar("#pantalla-activar");
  }
  const clave = await leerClave("catalogo");
  if (clave) {
    try { await cargarCatalogo(clave); return entrar(); }
    catch { await borrarClave("catalogo"); }
  }
  mostrar("#pantalla-ingreso");
}

$("#copiar-equipo").onclick = () => copiar($("#codigo-equipo").value);
$("#enviar-equipo").onclick = () => porWhatsApp("Código de equipo para Serviprof Ventas:\n" + $("#codigo-equipo").value);
$("#activar").onclick = async () => {
  try { await usarActivacion($("#codigo-activacion").value); arrancar(); }
  catch { $("#error-activar").textContent = "Ese código no sirve para este celular. Revisá que esté completo."; }
};
$("#activar-admin").onclick = async () => {
  try {
    const secreto = await secretoConClaveAdmin($("#clave-admin-activar").value.trim());
    await usarActivacion(await crearActivacion(secreto, $("#codigo-equipo").value));
    $("#clave-admin-activar").value = "";
    await marcarAdmin(true);
    arrancar();
  } catch { $("#error-activar").textContent = "Clave de administrador incorrecta."; }
};

$("#form-ingreso").onsubmit = async (ev) => {
  ev.preventDefault();
  $("#error-ingreso").textContent = "Entrando…";
  const claveAdmin = $("#clave-admin-ingreso").value.trim();
  if (claveAdmin) {
    try { await secretoConClaveAdmin(claveAdmin); }
    catch { $("#error-ingreso").textContent = "Clave de administrador incorrecta."; return; }
  }
  try {
    const sobre = await pedir("datos/catalogo.json");
    const secreto = await leerClave("secreto");
    const frase = `${secreto}|${$("#usuario").value.trim().toLowerCase()}|${$("#clave").value.trim()}`;
    const clave = await derivar(frase, deB64(sobre.sal), sobre.iteraciones);
    await cargarCatalogo(clave, sobre);
    await guardarClave("catalogo", clave);
    if (claveAdmin) await marcarAdmin(true);
    $("#clave").value = "";
    $("#clave-admin-ingreso").value = "";
    $("#ingreso-admin").open = false;
    $("#error-ingreso").textContent = "";
    entrar();
  } catch {
    $("#error-ingreso").textContent = "Usuario o clave incorrectos.";
  }
};

// ---------- catalogo ----------
let catalogo = null;
let ivCargado = ""; // cada publicacion cambia el iv: sirve para saber si hay una lista nueva

async function cargarCatalogo(clave, sobre) {
  sobre = sobre || (await pedir("datos/catalogo.json"));
  const plano = new TextDecoder().decode(await abrirSobre(clave, sobre));
  catalogo = JSON.parse(plano);
  ivCargado = sobre.iv;
  catalogo.productos = catalogo.productos.map(([a, d, p, f, c, m]) =>
    ({ a, d, p, f, c, m, t: normal(`${a} ${d} ${catalogo.marcas[m]}`) }));
}

// ---------- venta ----------
const nueva = () => ({ tipo: "publico", items: [], desc: 0, descTipo: "%", pago: "", obs: "", factura: false, tel: "" });
let venta = Object.assign(nueva(), leer("borrador", {}));
const guardarBorrador = () => escribir("borrador", venta);

const precioDe = (it) => (venta.tipo === "profesional" ? it.f : it.p);
const importeDe = (it) => precioDe(it) * it.cant * (1 - (it.desc || 0) / 100);
function totales() {
  const subtotal = venta.items.reduce((s, it) => s + importeDe(it), 0);
  const d = Math.max(0, Number(venta.desc) || 0);
  const rebaja = venta.descTipo === "%" ? subtotal * Math.min(d, 100) / 100 : Math.min(d, subtotal);
  return { subtotal: Math.round(subtotal), total: Math.round(subtotal - rebaja) };
}

function entrar() {
  mostrar("#app");
  $("#panel-equipos").hidden = !esAdmin;
  llenarCatalogoEnPantalla();
  const cambiados = actualizarVentaEnCurso();
  const eq = leer("equipo", {});
  $("#sucursal").value = eq.sucursal || "";
  $("#nombre-equipo").value = eq.nombre || "";
  $("#desc-total").value = venta.desc || "";
  $("#desc-total-tipo").value = venta.descTipo;
  $("#obs").value = venta.obs;
  $("#fact-wsp").checked = venta.factura;
  $("#telefono").value = venta.tel;
  pintarVenta();
  pintarEtiquetas();
  avisarSiCambio(cambiados);
  actualizarConCartel();
}

// ---------- cartel: no se usa la app hasta saber que los precios estan al dia ----------
const DEMORA_MS = 8000; // si en este tiempo no pudo, se deja usar avisando (cortes de luz, poca senal)
const VIGENCIA_MS = 15 * 60 * 1000; // al volver a la app antes de esto se revisa sin tapar la pantalla
let entendido = 0; // cuando toco "Entendido" sin haber podido actualizar
let descartado = false;
const MINIMO_MS = 2000; // para que "Actualizando" se llegue a leer aunque la señal sea buena
const LISTO_MS = 2000; // cuanto queda el "Precios al dia"
let turno = 0; // cada vez que se muestra el cartel; lo viejo que termina tarde no lo toca
let conCartel = false;
const pausa = (ms) => new Promise((ok) => setTimeout(ok, Math.max(0, ms)));

function cartel(titulo, texto = "", { reintentar = false, seguir = "" } = {}) {
  $("#bloqueo-titulo").textContent = titulo;
  $("#bloqueo-texto").textContent = texto;
  $("#bloqueo-reintentar").hidden = !reintentar;
  $("#bloqueo-seguir").hidden = !seguir;
  $("#bloqueo-seguir").textContent = seguir;
  $("#bloqueo").hidden = false;
  document.activeElement?.blur();
}
const cerrarCartel = () => { $("#bloqueo").hidden = true; };
const cartelSinInternet = () => {
  if (!catalogo || descartado) return;
  cartel("Sin internet", `Precios del ${catalogo.fecha}. Pueden no ser los últimos.`, { reintentar: true, seguir: "Entendido" });
};
const cartelClaves = () => cartel("Cambiaron las claves", "Volvé a entrar.", { seguir: "Entrar" });

async function actualizarConCartel() {
  if (!catalogo) return;
  descartado = false;
  if (!navigator.onLine) { ultimaRevision = "sin"; pintarEstado(); return cartelSinInternet(); }
  cartel("Actualizando precios…");
  const mio = ++turno;
  const desde = Date.now();
  conCartel = true;
  const reloj = setTimeout(cartelSinInternet, DEMORA_MS);
  const ok = await revisarPrecios(); // si cambiaron las claves, el cartel lo pone la revision
  clearTimeout(reloj);
  if (mio !== turno) return;
  if (ok && !descartado && catalogo) {
    await pausa(MINIMO_MS - (Date.now() - desde));
    if (mio !== turno) return;
    cartel("✓ Precios al día", `Lista del ${catalogo.fecha}`);
    await pausa(LISTO_MS);
    if (mio !== turno) return;
    cerrarCartel();
  }
  conCartel = false;
  if (!ok && ultimaRevision === "sin") { await pausa(MINIMO_MS - (Date.now() - desde)); if (mio === turno) cartelSinInternet(); }
}

$("#bloqueo-reintentar").onclick = () => actualizarConCartel();
$("#bloqueo-seguir").onclick = () => {
  if (ultimaRevision === "clave") { cerrarCartel(); return $("#salir").click(); }
  descartado = true;
  entendido = Date.now();
  cerrarCartel();
}

function llenarCatalogoEnPantalla() {
  for (const sel of [$("#marca"), $("#et-marca")]) {
    const antes = sel.selectedIndex > 0 ? sel.options[sel.selectedIndex].textContent : "";
    sel.replaceChildren(el("option", { value: "" }, "Todas las marcas"),
      ...catalogo.marcas.map((m, i) => [m, i]).sort((x, y) => x[0].localeCompare(y[0], "es"))
        .map(([m, i]) => el("option", { value: String(i) }, m)));
    const i = antes ? catalogo.marcas.indexOf(antes) : -1;
    sel.value = i >= 0 ? String(i) : "";
  }
  $("#estado-catalogo").textContent = `Precios del ${catalogo.fecha} · ${catalogo.productos.length} productos`;
  pintarEstado();
}

// ---------- actualizacion automatica de precios ----------
// Se revisa al abrir, al volver a la app, al recuperar internet y cada 10 minutos.
let revisando = null;
let ultimaRevision = ""; // "ok" | "sin" (no se pudo llegar) | "clave" (cambiaron las claves)

// la venta que quedo a medio hacer toma los precios nuevos (los VAR/ACP se respetan)
function actualizarVentaEnCurso() {
  let cambiados = 0;
  for (const it of venta.items) {
    if (esSuelto(it.m)) continue;
    const p = catalogo.productos.find((x) => x.a === it.a && catalogo.marcas[x.m] === it.m);
    if (p && (p.p !== it.p || p.f !== it.f)) { it.p = p.p; it.f = p.f; cambiados++; }
  }
  if (cambiados) guardarBorrador();
  return cambiados;
}

function avisarSiCambio(cambiados) {
  const antes = leer("lista", "");
  escribir("lista", catalogo.fecha);
  if (cambiados) aviso(`Precios nuevos: cambiaron ${cambiados} artículo(s) de la venta en curso. Revisá el total.`, 8000);
  else if (antes && antes !== catalogo.fecha) aviso(`Precios actualizados: lista del ${catalogo.fecha}`, 6000);
}

async function buscarListaNueva() {
  try {
    if (navigator.serviceWorker) navigator.serviceWorker.getRegistration().then((r) => r && r.update()).catch(() => {});
    let sobre;
    try { sobre = await pedir("datos/catalogo.json?revisar"); }
    catch { ultimaRevision = "sin"; return false; }
    if (!catalogo) return false;
    if (sobre.iv !== ivCargado) {
      try { await cargarCatalogo(await leerClave("catalogo"), sobre); }
      catch { ultimaRevision = "clave"; cartelClaves(); return false; }
      llenarCatalogoEnPantalla();
      const cambiados = actualizarVentaEnCurso();
      if (cambiados) pintarVenta();
      if (!$("#et-lista").contains(document.activeElement)) pintarEtiquetas();
      // las listas de busqueda tienen los precios viejos: se rehacen
      $("#resultados").replaceChildren();
      $("#et-resultados").replaceChildren();
      pintarResultados();
      avisarSiCambio(cambiados);
    }
    ultimaRevision = "ok";
    escribir("revisado", Date.now());
    if (!conCartel) cerrarCartel();
    return true;
  } finally { pintarEstado(); }
}

// si ya hay una revision en marcha, se espera esa
function revisarPrecios() {
  if (!catalogo) return Promise.resolve(false);
  revisando = revisando || buscarListaNueva().finally(() => { revisando = null; });
  return revisando;
}

function pintarEstado() {
  const e = $("#estado-revision");
  const cuando = leer("revisado", 0);
  const dias = cuando ? Math.floor((Date.now() - cuando) / 86400000) : 0;
  const hora = cuando ? new Date(cuando).toLocaleString("es-AR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false }) : "";
  let texto = "";
  if (ultimaRevision === "clave") texto = "⚠ Cambiaron las claves: cerrá sesión y volvé a entrar";
  else if (ultimaRevision === "ok" && navigator.onLine) texto = `✓ Al día · revisado ${hora}`;
  else if (dias >= 1) texto = `⚠ Sin revisar hace ${dias} día(s): conectate a internet`;
  else if (ultimaRevision === "sin" || !navigator.onLine) texto = hora ? `Sin conexión · revisado ${hora}` : "Sin conexión: no se pudo revisar";
  else texto = "Revisando precios…";
  e.textContent = texto;
  e.classList.toggle("viejo", texto.startsWith("⚠"));
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden || !catalogo) return;
  pintarEstado();
  if (Date.now() - Math.max(leer("revisado", 0), entendido) > VIGENCIA_MS) actualizarConCartel();
  else revisarPrecios();
});
window.addEventListener("online", () => ($("#bloqueo").hidden ? revisarPrecios() : actualizarConCartel()));
window.addEventListener("offline", () => catalogo && pintarEstado());
setInterval(() => { if (!document.hidden) revisarPrecios(); }, 10 * 60 * 1000);

// Si se publico una version nueva de la app, se recarga sola: enseguida si recien se abrio,
// y si no, cuando la app queda de fondo (la venta en curso y las etiquetas quedan guardadas).
function vigilarVersion() {
  if (!navigator.serviceWorker.controller) return; // primera instalacion: nada que recargar
  let pendiente = false;
  let recargado = false;
  const recargar = () => { if (!recargado) { recargado = true; location.reload(); } };
  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (performance.now() < 10000 && !$("#app").contains(document.activeElement)) return recargar();
    pendiente = true;
  });
  document.addEventListener("visibilitychange", () => { if (pendiente && document.hidden) recargar(); });
}

// el buscador y el lector sirven en dos pantallas: vender y hacer etiquetas
let vista = "venta";
const caja = () => (vista === "etiquetas"
  ? { marca: "#et-marca", buscar: "#et-buscar", resultados: "#et-resultados", elegir: agregarEtiqueta, precio: (p) => p.p }
  : { marca: "#marca", buscar: "#buscar", resultados: "#resultados", elegir: agregar, precio: precioDe });

function buscar() {
  const texto = normal($(caja().buscar).value.trim());
  const marca = $(caja().marca).value;
  if (!texto && marca === "") return [];
  const palabras = texto.split(/\s+/).filter(Boolean);
  return catalogo.productos.filter((p) =>
    (marca === "" || p.m === Number(marca)) &&
    (palabras.every((w) => p.t.includes(w)) || (texto.length >= 6 && p.c.includes(sinCeros(texto)))));
}

function pintarResultados() {
  const c = caja();
  const todos = buscar();
  const lista = todos.slice(0, 60).map((p) =>
    el("li", { onclick: () => c.elegir(p) },
      el("div", {}, el("div", { class: "desc" }, p.d), el("div", { class: "meta" }, `${p.a} · ${catalogo.marcas[p.m]}`)),
      el("div", { class: "precio" }, c.precio(p) ? plata(c.precio(p)) : "a poner")));
  if (todos.length > 60) lista.push(el("p", { class: "vacio" }, `Hay ${todos.length - 60} más: escribí algo para achicar la lista.`));
  if (!todos.length && $(c.buscar).value.trim()) lista.push(el("p", { class: "vacio" }, "No encontré ningún producto."));
  $(c.resultados).replaceChildren(...lista);
}

function agregar(p) {
  const ya = venta.items.find((i) => i.a === p.a && i.m === catalogo.marcas[p.m]);
  if (ya) ya.cant += 1;
  else venta.items.push({ a: p.a, d: p.d, m: catalogo.marcas[p.m], p: p.p, f: p.f, cant: 1, desc: 0 });
  guardarBorrador();
  $("#buscar").value = "";
  pintarResultados();
  pintarVenta();
  aviso("Agregado: " + p.d);
}

// los lectores (y Excel) pueden comerse los ceros de adelante de un codigo de barras
const sinCeros = (c) => c.replace(/^0+/, "");
function porCodigo(codigo) {
  const p = catalogo.productos.find((x) => x.c && sinCeros(x.c) === sinCeros(codigo)) ||
            catalogo.productos.find((x) => x.a.toLowerCase() === codigo.toLowerCase());
  if (p) caja().elegir(p);
  return !!p;
}

function pintarTotales() {
  const { subtotal, total } = totales();
  $("#subtotal").textContent = plata(subtotal);
  $("#total").textContent = plata(total);
}

function pintarVenta() {
  $$(".tipo button").forEach((b) => b.classList.toggle("activo", b.dataset.tipo === venta.tipo));
  $$("#pagos button").forEach((b) => b.classList.toggle("activo", b.dataset.pago === venta.pago));
  $("#telefono").hidden = !venta.factura;
  $("#carrito-vacio").hidden = venta.items.length > 0;
  $("#carrito").replaceChildren(...venta.items.map((it, n) => {
    const importe = el("span", { class: "importe" }, plata(importeDe(it)));
    const refrescar = () => { guardarBorrador(); importe.textContent = plata(importeDe(it)); pintarTotales(); };
    const cambiar = (c) => { it.cant = Math.max(1, Math.round(c) || 1); guardarBorrador(); pintarVenta(); };
    return el("li", {},
      el("div", { class: "arriba" },
        esSuelto(it.m)
          ? el("div", { class: "suelto" },
            el("input", { value: it.d, "aria-label": "Descripción", oninput: (e) => { it.d = e.target.value; guardarBorrador(); } }),
            el("label", { class: "dto" }, `${it.a} · Precio $`,
              el("input", { type: "number", inputMode: "decimal", min: "0", value: precioDe(it) ? String(precioDe(it)) : "",
                oninput: (e) => { it.p = it.f = Math.max(0, Number(e.target.value) || 0); refrescar(); } })))
          : el("div", {}, el("div", { class: "desc" }, it.d), el("div", { class: "meta" }, `${it.a} · ${plata(precioDe(it))} c/u`)),
        el("button", { class: "quitar", "aria-label": "Quitar", onclick: () => { venta.items.splice(n, 1); guardarBorrador(); pintarVenta(); } }, "✕")),
      el("div", { class: "controles" },
        el("div", { class: "cantidad" },
          el("button", { "aria-label": "Uno menos", onclick: () => cambiar(it.cant - 1) }, "−"),
          el("input", { type: "number", inputMode: "numeric", value: String(it.cant), "aria-label": "Cantidad", onchange: (e) => cambiar(Number(e.target.value)) }),
          el("button", { "aria-label": "Uno más", onclick: () => cambiar(it.cant + 1) }, "+")),
        el("label", { class: "dto" }, "Desc. %",
          el("input", { type: "number", inputMode: "decimal", min: "0", max: "100", value: it.desc ? String(it.desc) : "",
            oninput: (e) => { it.desc = Math.min(100, Math.max(0, Number(e.target.value) || 0)); refrescar(); } })),
        importe));
  }));
  pintarTotales();
}

const esSuelto = (marca) => marca === "Varios" || marca === "ACP";

$("#buscar").addEventListener("input", pintarResultados);
$("#buscar").addEventListener("keydown", (e) => {
  // lector de codigos (pistola) o Enter: agrega si el codigo es exacto
  if (e.key === "Enter") { e.preventDefault(); porCodigo(e.target.value.trim()); }
});
$("#marca").onchange = pintarResultados;
$$(".tipo button").forEach((b) => (b.onclick = () => { venta.tipo = b.dataset.tipo; guardarBorrador(); pintarVenta(); pintarResultados(); }));
$$("#pagos button").forEach((b) => (b.onclick = () => { venta.pago = b.dataset.pago; guardarBorrador(); pintarVenta(); }));
$("#desc-total").oninput = (e) => { venta.desc = Number(e.target.value) || 0; guardarBorrador(); pintarTotales(); };
$("#desc-total-tipo").onchange = (e) => { venta.descTipo = e.target.value; guardarBorrador(); pintarTotales(); };
$("#obs").oninput = (e) => { venta.obs = e.target.value; guardarBorrador(); };
$("#fact-wsp").onchange = (e) => { venta.factura = e.target.checked; guardarBorrador(); pintarVenta(); };
$("#telefono").oninput = (e) => { venta.tel = e.target.value; guardarBorrador(); };

function limpiar() {
  venta = Object.assign(nueva(), {});
  guardarBorrador();
  $("#desc-total").value = ""; $("#desc-total-tipo").value = "%";
  $("#obs").value = ""; $("#fact-wsp").checked = false; $("#telefono").value = "";
  $("#error-venta").textContent = "";
  pintarVenta();
}
$("#vaciar").onclick = () => { if (!venta.items.length || confirm("¿Vaciar el comprobante sin guardar?")) limpiar(); };

$("#guardar").onclick = () => {
  const error = (t) => { $("#error-venta").textContent = t; };
  const eq = leer("equipo", {});
  if (!venta.items.length) return error("Agregá al menos un producto.");
  if (venta.items.some((it) => !precioDe(it))) return error("Hay un artículo sin precio: escribilo antes de guardar.");
  if (!venta.pago) return error("Elegí la forma de pago.");
  if (venta.factura && venta.tel.replace(/\D/g, "").length < 8) return error("Escribí el número de teléfono del cliente.");
  if (!eq.sucursal) return error("Primero elegí la sucursal en Ajustes.");
  const numero = leer("ultimo", 0) + 1;
  const { subtotal, total } = totales();
  const ventas = leer("ventas", []);
  ventas.push({
    numero, fecha: new Date().toISOString(), sucursal: eq.sucursal, equipo: eq.nombre || "", tipo: venta.tipo,
    items: venta.items.map((it) => ({ a: it.a, d: it.d, m: it.m, cant: it.cant, precio: precioDe(it), desc: it.desc || 0, importe: Math.round(importeDe(it)) })),
    subtotal, desc: Number(venta.desc) || 0, descTipo: venta.descTipo, total,
    pago: venta.pago, obs: venta.obs.trim(), factura: venta.factura, tel: venta.factura ? venta.tel.trim() : "",
    facturada: false, anulada: false,
  });
  escribir("ventas", ventas);
  escribir("ultimo", numero);
  limpiar();
  aviso(`Venta N° ${numero} guardada: ${plata(total)}`);
  window.scrollTo({ top: 0, behavior: "smooth" });
};

// ---------- etiquetas de precio ----------
let etiquetas = leer("etiquetas", []);
const guardarEtiquetas = () => escribir("etiquetas", etiquetas);

const DISENOS = { izq: "Logo chico a la izquierda", centro: "Logo arriba, centrado", horizontal: "Horizontal: precio y profesional al costado" };
const TAMANOS = { chica: [50, 30, "Chica (50 × 30 mm)"], mediana: [72, 40, "Mediana (72 × 40 mm)"], grande: [72, 50, "Grande (72 × 50 mm)"], otro: [0, 0, "Otro tamaño…"] };
const config = () => Object.assign({ diseno: "izq", tam: "mediana", ancho: 72, alto: 40, papel: "80" }, leer("etq", {}));
const guardarConfig = (c) => escribir("etq", c);
const anchoUtil = (c) => (c.papel === "58" ? 48 : 72); // mm que de verdad imprime la termica

function medidas(c) {
  const [w0, h0] = c.tam === "otro" ? [c.ancho, c.alto] : TAMANOS[c.tam];
  return { w: Math.min(anchoUtil(c), Math.max(25, Number(w0) || 72)), h: Math.min(150, Math.max(18, Number(h0) || 40)) };
}

// en la etiqueta del estante no hace falta el nombre del apartado
const paraEtiqueta = (d) => d.replace(/\s+PROD\.? VARIOS$/i, "");

// las de los articulos sueltos (VAR/ACP) se escriben a mano; el resto toma siempre el catalogo actual
function alDia(e) {
  if (esSuelto(e.m) || !catalogo) return e;
  const p = catalogo.productos.find((x) => x.a === e.a && catalogo.marcas[x.m] === e.m);
  if (p) Object.assign(e, { d: paraEtiqueta(p.d), p: p.p, f: p.f });
  return e;
}

function agregarEtiqueta(p) {
  const m = catalogo.marcas[p.m];
  const ya = !esSuelto(m) && etiquetas.find((e) => e.a === p.a && e.m === m);
  if (ya) ya.copias += 1;
  else etiquetas.unshift({ a: p.a, d: paraEtiqueta(p.d), m, p: p.p, f: p.f, copias: 1 });
  guardarEtiquetas();
  $("#et-buscar").value = "";
  pintarResultados();
  pintarEtiquetas();
  aviso("Etiqueta agregada: " + p.d);
}

const fechaPrecio = () => String(catalogo?.fecha || "").slice(0, 5);

// El tamano de letra se calcula para un diseno "base" y se achica o agranda segun la etiqueta elegida
function dibujarEtiqueta(e, c = config()) {
  const { w, h } = medidas(c);
  const base = { izq: [72, 53], centro: [72, 52], horizontal: [72, 36] }[c.diseno];
  const u = Math.min(w / base[0], h / base[1]);
  const grande = e.p ? plata(e.p) : "$ —";
  const mm = (v) => `calc(${v.toFixed(2)}mm * var(--u))`;
  const logo = el("img", { class: "et-logo", src: "img/logo-etiqueta.png", alt: "Serviprof" });
  const desc = el("div", { class: "et-desc" }, e.d);
  const pie = el("div", { class: "et-pie" }, [e.a, fechaPrecio()].filter(Boolean).join(" · "));
  let dentro;
  if (c.diseno === "horizontal") {
    dentro = [
      el("div", { class: "et-cab" }, logo, pie), desc,
      el("div", { class: "et-fila" },
        el("div", { class: "et-publico", style: `font-size:${mm(Math.min(13, 41 / (grande.length * 0.6)))}` }, grande),
        e.f ? el("div", { class: "et-prof" }, el("small", {}, "Prof:"), plata(e.f)) : null)];
  } else {
    dentro = [logo, c.diseno === "izq" ? el("div", { class: "et-linea" }) : null,
      el("div", { class: "et-medio" }, desc,
        el("div", { class: "et-publico", style: `font-size:${mm(Math.min(c.diseno === "izq" ? 14 : 15, 72 / (grande.length * 0.6)))}` }, grande),
        e.f ? el("div", { class: "et-prof" }, `Prof: ${plata(e.f)}`) : null),
      pie];
  }
  return el("div", { class: `etiqueta ${c.diseno}`, style: `width:${w}mm;height:${(h - 0.6).toFixed(1)}mm;--u:${u.toFixed(3)}` }, ...dentro);
}

const cuantasEtiquetas = () => etiquetas.reduce((s, e) => s + e.copias, 0);
function pintarMuestra() {
  $("#et-titulo-muestra").hidden = !etiquetas.length;
  $("#et-muestra").replaceChildren(...(etiquetas.length ? [dibujarEtiqueta(etiquetas[0])] : []));
  const n = cuantasEtiquetas();
  $("#et-imprimir").textContent = n ? `Imprimir ${n} ${n === 1 ? "etiqueta" : "etiquetas"}` : "Imprimir";
}

function pintarConfig() {
  const c = config();
  $("#et-diseno").replaceChildren(...Object.entries(DISENOS).map(([k, v]) => el("option", { value: k, selected: k === c.diseno }, v)));
  $("#et-tam").replaceChildren(...Object.entries(TAMANOS).map(([k, v]) => el("option", { value: k, selected: k === c.tam }, v[2])));
  $("#et-medidas").hidden = c.tam !== "otro";
  $("#et-ancho").value = c.ancho;
  $("#et-alto").value = c.alto;
  $("#et-papel").value = c.papel;
}
const cambiarConfig = (datos) => { guardarConfig({ ...config(), ...datos }); pintarConfig(); pintarMuestra(); };
$("#et-diseno").onchange = (e) => cambiarConfig({ diseno: e.target.value });
$("#et-tam").onchange = (e) => cambiarConfig({ tam: e.target.value });
$("#et-ancho").oninput = (e) => cambiarConfig({ ancho: Number(e.target.value) || 72 });
$("#et-alto").oninput = (e) => cambiarConfig({ alto: Number(e.target.value) || 40 });
$("#et-papel").onchange = (e) => cambiarConfig({ papel: e.target.value });

function pintarEtiquetas() {
  etiquetas.forEach(alDia);
  pintarConfig();
  $("#et-vacio").hidden = etiquetas.length > 0;
  $("#et-lista").replaceChildren(...etiquetas.map((e, n) => {
    const suelto = esSuelto(e.m);
    const tocar = (campo, valor) => { e[campo] = valor; guardarEtiquetas(); pintarMuestra(); };
    const copias = (c) => { e.copias = Math.min(200, Math.max(1, Math.round(c) || 1)); guardarEtiquetas(); pintarEtiquetas(); };
    const precio = (campo, texto) => suelto
      ? el("label", {}, texto, el("input", { type: "number", inputMode: "decimal", min: "0", value: e[campo] ? String(e[campo]) : "",
        oninput: (ev) => tocar(campo, Math.max(0, Number(ev.target.value) || 0)) }))
      : el("div", { class: "fijo" }, el("small", {}, texto), plata(e[campo]));
    return el("li", {},
      el("div", { class: "arriba" },
        suelto
          ? el("div", { class: "suelto" }, el("input", { value: e.d, placeholder: `Descripción (${e.a})`, "aria-label": "Descripción", oninput: (ev) => tocar("d", ev.target.value) }))
          : el("div", {}, el("div", { class: "desc" }, e.d), el("div", { class: "meta" }, `${e.a} · ${e.m}`)),
        el("button", { class: "quitar", "aria-label": "Quitar", onclick: () => { etiquetas.splice(n, 1); guardarEtiquetas(); pintarEtiquetas(); } }, "✕")),
      el("div", { class: "precios" }, precio("p", "Precio público (grande)"), precio("f", "Precio profesional (chico)")),
      el("div", { class: "controles" },
        el("span", { class: "meta" }, "Copias"),
        el("div", { class: "cantidad" },
          el("button", { "aria-label": "Una menos", onclick: () => copias(e.copias - 1) }, "−"),
          el("input", { type: "number", inputMode: "numeric", value: String(e.copias), "aria-label": "Copias", onchange: (ev) => copias(Number(ev.target.value)) }),
          el("button", { "aria-label": "Una más", onclick: () => copias(e.copias + 1) }, "+"))));
  }));
  pintarMuestra();
}

// cada etiqueta es una "pagina" aparte: asi la impresora corta entre una y otra
async function armarHoja() {
  const c = config();
  let regla = $("#regla-papel");
  if (!regla) document.head.append((regla = el("style", { id: "regla-papel" })));
  regla.textContent = `@page { size: ${c.papel}mm ${medidas(c).h}mm; margin: 0 }`;
  const hojas = etiquetas.flatMap((e) => Array.from({ length: e.copias }, () => dibujarEtiqueta(e, c)));
  $("#hoja-impresion").replaceChildren(...hojas);
  await Promise.all([...$("#hoja-impresion").querySelectorAll("img")].map((i) => i.decode().catch(() => {})));
}

$("#et-imprimir").onclick = async () => {
  const error = (t) => { $("#et-error").textContent = t; };
  error("");
  if (!etiquetas.length) return error("Primero agregá algún producto.");
  if (etiquetas.some((e) => !e.d.trim() || !e.p)) return error("Hay una etiqueta sin descripción o sin precio público.");
  await armarHoja();
  window.print();
};
$("#et-vaciar").onclick = () => { if (!etiquetas.length || confirm("¿Borrar todas las etiquetas de la lista?")) { etiquetas = []; guardarEtiquetas(); pintarEtiquetas(); } };
$("#et-buscar").addEventListener("input", pintarResultados);
$("#et-buscar").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); porCodigo(e.target.value.trim()); } });
$("#et-marca").onchange = pintarResultados;
$("#et-escanear").onclick = () => $("#escanear").click();

// ---------- ventas guardadas ----------
const fechaCorta = (iso) => new Date(iso).toLocaleString("es-AR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false });

function textoVenta(v) {
  const lineas = [`*Venta N° ${v.numero}* - ${v.sucursal}${v.equipo ? " (" + v.equipo + ")" : ""}`,
    `${fechaCorta(v.fecha)} - Precio ${v.tipo === "profesional" ? "profesional" : "público"}`];
  for (const i of v.items) lineas.push(`${i.cant} x [${i.a}] ${i.d} - ${plata(i.precio)}${i.desc ? ` (-${i.desc}%)` : ""} = ${plata(i.importe)}`);
  if (v.desc) lineas.push(`Subtotal ${plata(v.subtotal)} - Descuento ${v.descTipo === "%" ? v.desc + "%" : plata(v.desc)}`);
  lineas.push(`*TOTAL ${plata(v.total)}* - ${v.pago}`);
  if (v.obs) lineas.push("Obs: " + v.obs);
  if (v.factura) lineas.push("ENVIAR FACTURA POR WHATSAPP AL " + v.tel);
  return lineas.join("\n");
}

function cambiarVenta(numero, datos) {
  const ventas = leer("ventas", []);
  Object.assign(ventas.find((v) => v.numero === numero), datos);
  escribir("ventas", ventas);
  pintarVentas();
}

function pintarVentas() {
  const ventas = leer("ventas", []);
  const pendientes = ventas.filter((v) => !v.anulada && !v.facturada);
  const suma = pendientes.reduce((s, v) => s + v.total, 0);
  const porPago = ["Efectivo", "Transferencia", "Tarjeta"]
    .map((p) => `${p}: ${plata(pendientes.filter((v) => v.pago === p).reduce((s, v) => s + v.total, 0))}`).join(" · ");
  $("#resumen-ventas").replaceChildren(el("span", {}, `${pendientes.length} ${pendientes.length === 1 ? "venta" : "ventas"} sin facturar`), el("strong", {}, plata(suma)), el("span", {}, porPago));

  $("#lista-ventas").replaceChildren(...[...ventas].reverse().map((v) =>
    el("li", { class: v.anulada ? "anulada" : "" },
      el("div", { class: "arriba" },
        el("div", {}, el("div", { class: "desc" }, `N° ${v.numero} · ${fechaCorta(v.fecha)}`),
          el("div", { class: "meta" }, v.items.map((i) => `${i.cant} x ${i.d}`).join(" | "))),
        el("div", { class: "precio" }, plata(v.total))),
      el("div", {},
        el("span", { class: "chip" }, v.pago), el("span", { class: "chip" }, v.tipo === "profesional" ? "Profesional" : "Público"),
        v.factura && el("span", { class: "chip alerta" }, "Factura por WhatsApp: " + v.tel),
        v.facturada && el("span", { class: "chip ok" }, "Facturada")),
      v.obs && el("div", { class: "meta" }, "Obs: " + v.obs),
      !v.anulada && el("div", { class: "acciones" },
        el("button", { class: "btn wsp", onclick: () => porWhatsApp(textoVenta(v)) }, "Enviar"),
        el("button", { class: "btn suave", onclick: () => cambiarVenta(v.numero, { facturada: !v.facturada }) }, v.facturada ? "No facturada" : "Ya facturada"),
        el("button", { class: "btn suave", onclick: () => { if (confirm(`¿Anular la venta N° ${v.numero}?`)) cambiarVenta(v.numero, { anulada: true }); } }, "Anular")))));
  if (!ventas.length) $("#lista-ventas").append(el("p", { class: "vacio" }, "No hay ventas en el listado."));
  $("#vaciar-ventas").hidden = !ventas.length;
  pintarArchivo();
}

// Vaciar el listado no borra nada: las ventas quedan archivadas con la fecha, como
// facturadas. La numeracion ("ultimo") no se reinicia.
$("#vaciar-ventas").onclick = () => {
  const ventas = leer("ventas", []);
  const cuantas = `${ventas.length} ${ventas.length === 1 ? "venta" : "ventas"}`;
  if (!confirm(`¿Ya las pasaste todas?\n\nSe van a guardar ${cuantas} como facturadas, con la fecha de hoy, y salen del listado.`)) return;
  const tanda = { fecha: new Date().toISOString(), ventas: ventas.map((v) => ({ ...v, facturada: !v.anulada })) };
  // Primero se archiva: si el celular no tiene lugar, el listado queda como estaba.
  try { escribir("archivo", [...leer("archivo", []), tanda]); }
  catch { return aviso("No se pudo guardar. El listado quedó como estaba."); }
  escribir("ventas", []);
  pintarVentas();
  aviso("Ventas guardadas. El listado quedó vacío.");
};

function pintarArchivo() {
  const archivo = leer("archivo", []);
  $("#archivo").hidden = !archivo.length;
  $("#lista-archivo").replaceChildren(...[...archivo].reverse().map((t) => {
    const validas = t.ventas.filter((v) => !v.anulada);
    const dia = new Date(t.fecha).toLocaleString("es-AR", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
    return el("li", {},
      el("div", { class: "arriba" },
        el("div", {}, el("div", { class: "desc" }, dia),
          el("div", { class: "meta" }, `${validas.length} ${validas.length === 1 ? "venta" : "ventas"}`)),
        el("div", { class: "precio" }, plata(validas.reduce((s, v) => s + v.total, 0)))),
      el("div", { class: "acciones" },
        el("button", { class: "btn suave", onclick: () => exportarVentas(t.ventas, t.fecha) }, "Exportar a Excel")));
  }));
}

$("#compartir-pendientes").onclick = async () => {
  const pendientes = leer("ventas", []).filter((v) => !v.anulada && !v.facturada);
  if (!pendientes.length) return aviso("No hay ventas sin facturar.");
  const texto = pendientes.map(textoVenta).join("\n\n");
  if (navigator.share) { try { await navigator.share({ text: texto }); return; } catch (e) { if (e.name === "AbortError") return; } }
  porWhatsApp(texto);
};

$("#exportar").onclick = () => exportarVentas(leer("ventas", []), new Date().toISOString());

async function exportarVentas(todas, fecha) {
  const ventas = todas.filter((v) => !v.anulada);
  if (!ventas.length) return aviso("No hay ventas para exportar.");
  const celda = (x) => {
    let t = String(x ?? "");
    if (/^[=+\-@]/.test(t)) t = "'" + t;
    return `"${t.replace(/"/g, '""')}"`;
  };
  const filas = [["Venta", "Fecha", "Sucursal", "Equipo", "Precio", "Artículo", "Descripción", "Cantidad", "Unitario", "Desc %", "Importe",
    "Desc total", "Total venta", "Forma de pago", "Observaciones", "Enviar factura a", "Facturada"]];
  for (const v of ventas) for (const i of v.items)
    filas.push([v.numero, fechaCorta(v.fecha), v.sucursal, v.equipo, v.tipo, i.a, i.d, i.cant, i.precio, i.desc, i.importe,
      v.desc ? (v.descTipo === "%" ? v.desc + "%" : v.desc) : "", v.total, v.pago, v.obs, v.tel, v.facturada ? "SI" : "NO"]);
  const csv = "﻿" + filas.map((f) => f.map(celda).join(";")).join("\r\n");
  const eq = leer("equipo", {});
  const nombre = `ventas ${eq.sucursal || ""} ${eq.nombre || ""} ${fecha.slice(0, 10)}.csv`.replace(/\s+/g, " ");
  const archivo = new File([csv], nombre, { type: "text/csv" });
  if (navigator.canShare && navigator.canShare({ files: [archivo] })) {
    try { await navigator.share({ files: [archivo] }); return; } catch (e) { if (e.name === "AbortError") return; }
  }
  const url = URL.createObjectURL(archivo);
  el("a", { href: url, download: nombre }).click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ---------- ajustes y equipos ----------
const guardarEquipo = () => escribir("equipo", { sucursal: $("#sucursal").value, nombre: $("#nombre-equipo").value.trim() });
$("#sucursal").onchange = () => { guardarEquipo(); $("#error-venta").textContent = ""; };
$("#nombre-equipo").oninput = guardarEquipo;
$("#salir").onclick = async () => { await borrarClave("catalogo"); await marcarAdmin(false); catalogo = null; mostrar("#pantalla-ingreso"); };
$("#actualizar-catalogo").onclick = async () => {
  if (await revisarPrecios()) aviso(`Precios del ${catalogo.fecha}`);
  else aviso("No se pudo actualizar: revisá internet (o puede que haya cambiado la clave).", 5000);
};

function pintarEquipos() {
  $("#admin-lista").replaceChildren(...leer("equipos", []).map((e) => el("li", {}, `${e.nombre} — habilitado el ${fechaCorta(e.fecha)}`)));
}
$("#admin-generar").onclick = async () => {
  const error = (t) => { $("#error-admin").textContent = t; };
  error("");
  let secreto;
  try { secreto = await secretoConClaveAdmin($("#admin-clave").value.trim()); }
  catch { return error("Clave de administrador incorrecta."); }
  try {
    const codigo = $("#admin-codigo").value.replace(/^.*:/s, "").replace(/\s+/g, "");
    $("#admin-respuesta").value = await crearActivacion(secreto, codigo);
    $("#admin-respuesta").hidden = false;
    $("#admin-acciones").hidden = false;
    escribir("equipos", [...leer("equipos", []), { nombre: $("#admin-nombre").value.trim() || "Sin nombre", fecha: new Date().toISOString() }]);
    pintarEquipos();
  } catch { error("Ese código de equipo no está completo."); }
};
$("#admin-copiar").onclick = () => copiar($("#admin-respuesta").value);
$("#admin-enviar").onclick = () => porWhatsApp($("#admin-respuesta").value);

// ---------- navegacion ----------
$$("nav button").forEach((b) => (b.onclick = () => {
  $$("nav button").forEach((x) => x.classList.toggle("activo", x === b));
  vista = b.dataset.vista;
  for (const v of ["venta", "ventas", "etiquetas", "ajustes"]) $("#vista-" + v).hidden = v !== vista;
  if (vista === "etiquetas") pintarEtiquetas();
  if (b.dataset.vista === "ventas") pintarVentas();
  if (b.dataset.vista === "ajustes") pintarEquipos();
  window.scrollTo(0, 0);
}));

function red() { $("#estado-red").textContent = navigator.onLine ? "Con internet" : "Sin internet"; }
window.addEventListener("online", red);
window.addEventListener("offline", red);
red();

// ---------- camara ----------
const FORMATOS = ["ean_13", "ean_8", "upc_a", "upc_e", "code_128"];
let flujo = null;
let sesion = 0; // cambia al cerrar la camara: corta el ciclo de lectura anterior
function cerrarCamara() {
  sesion++;
  if (flujo) flujo.getTracks().forEach((t) => t.stop());
  flujo = null;
  $("#video").srcObject = null;
  $("#linterna").hidden = true;
  $("#camara").hidden = true;
}
function leido(codigo) {
  cerrarCamara();
  if (porCodigo(codigo)) return;
  $(caja().buscar).value = codigo;
  pintarResultados();
  aviso("No hay ningún producto con el código " + codigo);
}
// Se intenta con el lector del telefono (Android) y ademas con ZXing (lib/zxing.min.js, para iPhone y como refuerzo)
const cargarZXing = () => (window.ZXing ? Promise.resolve() : new Promise((ok, mal) =>
  document.head.append(el("script", { src: "lib/zxing.min.js", onload: ok, onerror: mal }))));
cargarZXing().catch(() => {});

async function lectorNativo() {
  if (!("BarcodeDetector" in window)) return null;
  try {
    const sirve = await BarcodeDetector.getSupportedFormats();
    return sirve.includes("ean_13") ? new BarcodeDetector({ formats: FORMATOS.filter((f) => sirve.includes(f)) }) : null;
  } catch { return null; }
}

function leerConZXing(lienzo) {
  if (!window.ZXing) return null;
  const Z = window.ZXing;
  const pistas = new Map([
    [Z.DecodeHintType.POSSIBLE_FORMATS, [Z.BarcodeFormat.EAN_13, Z.BarcodeFormat.EAN_8, Z.BarcodeFormat.UPC_A, Z.BarcodeFormat.UPC_E, Z.BarcodeFormat.CODE_128]],
    [Z.DecodeHintType.TRY_HARDER, true],
  ]);
  for (const Binarizador of [Z.HybridBinarizer, Z.GlobalHistogramBinarizer]) {
    try {
      const foto = new Z.BinaryBitmap(new Binarizador(new Z.HTMLCanvasElementLuminanceSource(lienzo)));
      return new Z.MultiFormatReader().decode(foto, pistas).getText();
    } catch { /* no encontro nada */ }
  }
  return null;
}

// copia al lienzo el centro de la imagen (parteAlto/parteAncho = 1 es la imagen entera)
function recortar(lienzo, fuente, ancho, alto, parteAlto, maximo, parteAncho = 1) {
  const w = Math.round(ancho * parteAncho);
  const h = Math.round(alto * parteAlto);
  const escala = Math.min(1, maximo / w);
  lienzo.width = Math.round(w * escala);
  lienzo.height = Math.round(h * escala);
  lienzo.getContext("2d", { willReadFrequently: true })
    .drawImage(fuente, (ancho - w) / 2, (alto - h) / 2, w, h, 0, 0, lienzo.width, lienzo.height);
  return lienzo;
}
function girar(destino, origen) {
  destino.width = origen.height;
  destino.height = origen.width;
  const c = destino.getContext("2d", { willReadFrequently: true });
  c.translate(destino.width, 0);
  c.rotate(Math.PI / 2);
  c.drawImage(origen, 0, 0);
  return destino;
}

// ----- que camara, cuanto zoom y como enfocar -----
const ES_FRONTAL = /front|frontal|user|delantera|selfie/i;
// en iPhone las camaras "doble gran angular" y "triple" pasan solas a macro para enfocar de cerca
const MEJOR_PARA_CERCA = /triple|dual wide|doble.*angular|dual.*amplia|amplia.*dual/i;

const abrirVideo = (id) => navigator.mediaDevices.getUserMedia({
  audio: false,
  video: { ...(id ? { deviceId: { exact: id } } : { facingMode: { ideal: "environment" } }), width: { ideal: 1920 }, height: { ideal: 1080 } },
});

async function camarasTraseras() {
  if (!navigator.mediaDevices.enumerateDevices) return [];
  const todas = (await navigator.mediaDevices.enumerateDevices()).filter((d) => d.kind === "videoinput" && d.deviceId);
  return todas.filter((d) => !ES_FRONTAL.test(d.label));
}

const enfocaSola = (video) => !!video.getVideoTracks()[0].getCapabilities?.().focusMode?.includes("continuous");
const apagar = (video) => video.getTracks().forEach((x) => x.stop());

async function elegirCamara() {
  const guardada = leer("camara", "");
  if (guardada) { try { return await abrirVideo(guardada); } catch { localStorage.removeItem("camara"); } }
  const primera = await abrirVideo();
  if (enfocaSola(primera)) return primera;
  const idPrimera = primera.getVideoTracks()[0].getSettings?.().deviceId;
  const otras = (await camarasTraseras()).filter((d) => d.deviceId !== idPrimera);

  // Android: muchos abren una camara sin foco. Se busca otra trasera que enfoque sola y se recuerda.
  if (navigator.mediaDevices.getSupportedConstraints?.().focusMode && otras.length) {
    apagar(primera);
    for (const d of otras) {
      let video;
      try { video = await abrirVideo(d.deviceId); } catch { continue; }
      if (enfocaSola(video)) { escribir("camara", d.deviceId); return video; }
      apagar(video);
    }
    return abrirVideo();
  }

  // iPhone no informa el foco: se prefiere la camara que puede pasar a macro
  const mejor = otras.find((d) => MEJOR_PARA_CERCA.test(d.label));
  if (!mejor) return primera;
  apagar(primera);
  try { return await abrirVideo(mejor.deviceId); } catch { return abrirVideo(); }
}
let zoomDigital = 1; // se usa cuando el telefono no deja manejar el zoom de la camara

function prepararCamara(pista, video) {
  const puede = pista.getCapabilities ? pista.getCapabilities() : {};
  const ajustar = (c) => pista.applyConstraints({ advanced: [c] }).catch(() => {});
  const continuo = puede.focusMode && puede.focusMode.includes("continuous");
  if (continuo) ajustar({ focusMode: "continuous" });

  const aplicarZoom = (z) => {
    if (puede.zoom) {
      zoomDigital = 1;
      video.style.transform = "";
      ajustar({ zoom: Math.min(puede.zoom.max, Math.max(puede.zoom.min, z)) });
    } else {
      zoomDigital = z;
      video.style.transform = z > 1 ? `scale(${z})` : "";
    }
    escribir("zoom", z);
    $$("#zoom button").forEach((b) => b.classList.toggle("activo", Number(b.dataset.zoom) === z));
  };
  $$("#zoom button").forEach((b) => (b.onclick = () => aplicarZoom(Number(b.dataset.zoom))));
  aplicarZoom(leer("zoom", 2));

  // tocar la imagen vuelve a enfocar
  video.onclick = async () => {
    if (puede.focusMode && puede.focusMode.includes("single-shot")) {
      await ajustar({ focusMode: "single-shot" });
      setTimeout(() => continuo && ajustar({ focusMode: "continuous" }), 1500);
    } else if (continuo) ajustar({ focusMode: "continuous" });
  };

  $("#linterna").hidden = !puede.torch;
  let prendida = false;
  $("#linterna").onclick = () => { prendida = !prendida; ajustar({ torch: prendida }); };

  const ancho = pista.getSettings ? pista.getSettings() : {};
  $("#dato-camara").textContent = `${pista.label || "Cámara"} · ${ancho.width || "?"}×${ancho.height || "?"}` +
    ` · foco ${continuo ? "automático" : "del teléfono"}`;
}

$("#cambiar-camara").onclick = async () => {
  const lista = await camarasTraseras();
  if (lista.length < 2) return aviso("Este teléfono muestra una sola cámara trasera.");
  const actual = flujo?.getVideoTracks()[0].getSettings?.().deviceId;
  const siguiente = lista[(lista.findIndex((d) => d.deviceId === actual) + 1) % lista.length];
  escribir("camara", siguiente.deviceId);
  $("#escanear").click();
};

$("#cerrar-camara").onclick = cerrarCamara;
$("#escanear").onclick = async () => {
  cerrarCamara();
  const mia = sesion;
  try {
    await cargarZXing().catch(() => {});
    const abierta = await elegirCamara();
    if (mia !== sesion) return abierta.getTracks().forEach((x) => x.stop());
    flujo = abierta;
  } catch { return aviso("No pude abrir la cámara. Revisá el permiso."); }
  const video = $("#video");
  video.srcObject = flujo;
  $("#camara").hidden = false;
  await video.play().catch(() => {});
  if (mia !== sesion) return; // la cerraron mientras arrancaba
  prepararCamara(flujo.getVideoTracks()[0], video);

  const nativo = await lectorNativo();
  if (mia !== sesion) return;
  const lienzo = document.createElement("canvas");
  const girado = document.createElement("canvas");
  let vuelta = 0;
  const mirar = async () => {
    if (mia !== sesion) return;
    let codigo = null;
    if (video.videoWidth) {
      if (nativo) {
        try { const [hallado] = await nativo.detect(video); codigo = hallado && hallado.rawValue; } catch { /* cuadro sin lectura */ }
      }
      // alterna el recuadro (mas rapido), la imagen mas amplia y el codigo puesto de costado
      if (!codigo) {
        const paso = vuelta++ % 4;
        recortar(lienzo, video, video.videoWidth, video.videoHeight, (paso < 2 ? 0.45 : 1) / zoomDigital, 1280, 1 / zoomDigital);
        codigo = leerConZXing(paso === 3 ? girar(girado, lienzo) : lienzo);
      }
    }
    if (mia !== sesion) return;
    if (codigo) { if (navigator.vibrate) navigator.vibrate(80); return leido(codigo); }
    setTimeout(mirar, 100);
  };
  mirar();
};
// Alternativa si el video no lo engancha: una foto del codigo (usa toda la calidad de la camara)
$("#foto-codigo").onchange = async (ev) => {
  const archivo = ev.target.files[0];
  ev.target.value = "";
  if (!archivo) return;
  aviso("Leyendo la foto…");
  const url = URL.createObjectURL(archivo);
  try {
    await cargarZXing();
    const img = new Image();
    img.src = url;
    await img.decode();
    const lienzo = document.createElement("canvas");
    let codigo = null;
    const nativo = await lectorNativo();
    if (nativo) { try { const [hallado] = await nativo.detect(img); codigo = hallado && hallado.rawValue; } catch { /* sigue con ZXing */ } }
    for (const [parte, maximo] of [[1, 1600], [0.5, 1600], [1, 1000], [0.5, 2400], [1, 640]]) {
      if (codigo) break;
      codigo = leerConZXing(recortar(lienzo, img, img.naturalWidth, img.naturalHeight, parte, maximo));
    }
    if (codigo) leido(codigo);
    else aviso("No pude leer la foto. Que el código se vea grande, derecho y sin reflejo.");
  } catch { aviso("No pude abrir la foto."); }
  finally { URL.revokeObjectURL(url); }
};

arrancar();
