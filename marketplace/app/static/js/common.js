// Shared frontend helpers.
// Security notes:
//  * All dynamic content is inserted with textContent / DOM APIs - never
//    innerHTML - so product names etc. cannot inject script (XSS).
//  * The session token lives in an HttpOnly cookie (JS cannot read it); the
//    CSRF token is read from the mp_csrf cookie and echoed in X-CSRF-Token.
//  * The UI hides buttons for convenience only; every rule is enforced by the server.

export function getCookie(name) {
  const m = document.cookie.split("; ").find((c) => c.startsWith(name + "="));
  return m ? decodeURIComponent(m.slice(name.length + 1)) : null;
}

export async function api(method, path, body) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET") {
    const csrf = getCookie("mp_csrf");
    if (csrf) headers["X-CSRF-Token"] = csrf;
  }
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch (_) { data = null; }
  return { ok: res.ok, status: res.status, data: data || {} };
}

let _me;
export async function currentUser() {
  if (_me !== undefined) return _me;
  const r = await api("GET", "/api/auth/me");
  _me = r.ok ? r.data.user : null;
  return _me;
}

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "style") node.style.cssText = v; // CSSOM: allowed by our CSP (style attributes are not)
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

export function money(cents) {
  const n = Number(cents) || 0;
  return "$" + Math.floor(n / 100).toLocaleString("en-US") + "." + String(n % 100).padStart(2, "0");
}

export function flash(message, kind = "info") {
  const box = document.getElementById("flash");
  if (!box) return alert(message);
  box.replaceChildren(el("div", { class: `flash ${kind}`, text: message }));
  box.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

export function errorMessage(r) {
  if (r.status === 429) return "Too many attempts. Please wait a minute and try again.";
  return (r.data && r.data.message) || `Request failed (${r.status}).`;
}

export function hasRole(user, role) {
  return !!user && Array.isArray(user.roles) && user.roles.includes(role);
}

// ---- cart (stores only product ids + quantities + display labels) --------
const CART_KEY = "mp_cart_v1";
export const cart = {
  get() {
    try { return JSON.parse(localStorage.getItem(CART_KEY)) || []; } catch (_) { return []; }
  },
  save(items) {
    try { localStorage.setItem(CART_KEY, JSON.stringify(items)); } catch (_) { /* ignore */ }
    updateCartBadge();
  },
  add(product, qty) {
    const items = cart.get();
    if (items.length && items[0].seller_id !== product.seller_id) {
      return "Your cart has products from another store. All products in an order must come from one seller.";
    }
    const existing = items.find((i) => i.product_id === product.id);
    if (existing) existing.quantity += qty;
    else items.push({ product_id: product.id, quantity: qty, name: product.name,
                      seller_id: product.seller_id, store_name: product.store_name });
    cart.save(items);
    return null;
  },
  clear() { cart.save([]); },
};

function updateCartBadge() {
  const b = document.getElementById("cart-count");
  if (b) b.textContent = String(cart.get().reduce((s, i) => s + i.quantity, 0));
}

// ---- theme (light by default; dark is an opt-in remembered per browser) ----
const THEME_KEY = "mp_theme";
function storedTheme() {
  try { return localStorage.getItem(THEME_KEY) === "dark" ? "dark" : "light"; } catch (_) { return "light"; }
}
function applyTheme(theme) {
  if (theme === "dark") document.documentElement.setAttribute("data-theme", "dark");
  else document.documentElement.removeAttribute("data-theme");
}
applyTheme(storedTheme());

function themeToggle() {
  const label = () => (storedTheme() === "dark" ? "☀" : "☾");
  const btn = el("button", {
    class: "theme", type: "button", "aria-label": "Toggle dark mode", title: "Toggle dark mode", text: label(),
    onclick: () => {
      const next = storedTheme() === "dark" ? "light" : "dark";
      try { localStorage.setItem(THEME_KEY, next); } catch (_) { /* ignore */ }
      applyTheme(next);
      btn.textContent = label();
    },
  });
  return btn;
}

function navLink(href, text, extra) {
  const active = location.pathname === href;
  return el("a", { href, class: active ? "active" : null, "aria-current": active ? "page" : null }, text, extra || null);
}

function renderFooter() {
  if (document.querySelector("footer.site")) return;
  document.body.append(el("footer", { class: "site" },
    el("span", { text: "© 2026 Marketplace · EECE 503M project" }),
    el("span", { text: "Test environment: payments use simulated test cards only." })));
}

export async function renderNav() {
  const user = await currentUser();
  const nav = document.getElementById("nav");
  renderFooter();
  if (!nav) return user;
  const links = [el("a", { href: "/", class: "brand" }, el("span", { class: "logo", text: "M" }), "Marketplace"),
                 navLink("/", "Shop")];
  if (user) {
    if (hasRole(user, "buyer")) {
      links.push(navLink("/cart", "Cart", el("span", { id: "cart-count", class: "pill", text: "0" })));
      links.push(navLink("/orders", "My orders"));
    }
    if (hasRole(user, "buyer") || hasRole(user, "seller")) links.push(navLink("/seller", hasRole(user, "seller") ? "My store" : "Sell"));
    if (hasRole(user, "admin") || hasRole(user, "finance_officer")) {
      links.push(el("a", { href: "/api/docs", text: "API (Swagger)" }));
    }
    links.push(el("span", { class: "spacer" }));
    links.push(themeToggle());
    const initial = (user.full_name || "?").trim().charAt(0).toUpperCase();
    links.push(el("a", { href: "/account", class: location.pathname === "/account" ? "active user" : "user" },
      el("span", { class: "avatar", text: initial }), user.full_name));
    links.push(el("button", {
      class: "link", text: "Log out",
      onclick: async () => { await api("POST", "/api/auth/logout"); location.href = "/"; },
    }));
  } else {
    links.push(el("span", { class: "spacer" }));
    links.push(themeToggle());
    links.push(navLink("/login", "Log in"));
    links.push(el("a", { href: "/register", class: "btn small", text: "Create account" }));
  }
  nav.replaceChildren(...links);
  updateCartBadge();
  return user;
}

export function newIdempotencyKey() {
  if (crypto.randomUUID) return crypto.randomUUID();
  const a = new Uint8Array(16);
  crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function badge(status) {
  return el("span", { class: `badge ${status}`, text: status });
}
