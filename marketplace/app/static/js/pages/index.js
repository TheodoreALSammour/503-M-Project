import { api, cart, el, errorMessage, flash, hasRole, money, renderNav } from "../common.js";

const app = document.getElementById("app");
let user = null;
let page = 1;

function productCard(p) {
  const qty = el("input", { type: "number", min: "1", max: String(p.stock), value: "1", "aria-label": "Quantity" });
  const actions = [];
  const own = user && p.seller_id === user.id;
  if (p.stock < 1) {
    actions.push(el("span", { class: "muted", text: "Currently unavailable" }));
  } else if (own) {
    actions.push(el("span", { class: "muted", text: "Your product" }));
  } else if (hasRole(user, "buyer")) {
    actions.push(qty, el("button", {
      class: "small", text: "Add to cart",
      onclick: () => {
        const n = parseInt(qty.value, 10);
        if (!Number.isInteger(n) || n < 1) return flash("Quantity must be a positive whole number.", "error");
        const err = cart.add(p, n);
        flash(err || `Added ${n} × ${p.name} to your cart.`, err ? "error" : "ok");
      },
    }));
  } else if (!user) {
    actions.push(el("a", { href: "/login", class: "muted", text: "Log in to buy" }));
  }
  const stockClass = p.stock < 1 ? "stock out" : p.stock <= 5 ? "stock low" : "stock";
  const stockText = p.stock < 1 ? "Sold out" : p.stock <= 5 ? `Only ${p.stock} left` : `${p.stock} in stock`;
  const initial = (p.name || "?").trim().charAt(0).toUpperCase();
  return el("div", { class: "card product" },
    el("div", { class: `thumb c${Math.abs(Number(p.id) || 0) % 6}`, "aria-hidden": "true", text: initial }),
    el("div", { class: "body" },
      el("h3", { text: p.name }),
      el("div", { class: "store", text: p.store_name || "" }),
      el("p", { class: "desc", text: p.description }),
      el("div", { class: "meta" },
        el("span", { class: "price", text: money(p.price_cents) }),
        el("span", { class: stockClass, text: stockText })),
      el("div", { class: "row actions" }, actions)),
  );
}

async function load() {
  const q = document.getElementById("q").value.trim();
  const params = new URLSearchParams({ page: String(page), per_page: "12" });
  if (q) params.set("q", q);
  const r = await api("GET", "/api/products?" + params);
  const results = document.getElementById("results");
  if (!r.ok) return flash(errorMessage(r), "error");
  const { products, total, per_page } = r.data;
  results.replaceChildren(products.length ? el("div", { class: "grid" }, products.map(productCard))
                                          : el("div", { class: "empty", text: "No products found." }));
  const pages = Math.max(1, Math.ceil(total / per_page));
  document.getElementById("count").textContent = `${total} product${total === 1 ? "" : "s"}`;
  document.getElementById("pager").replaceChildren(
    el("button", { class: "secondary small", disabled: page <= 1, text: "← Prev", onclick: () => { page--; load(); } }),
    el("span", { class: "muted", text: `Page ${page} of ${pages}` }),
    el("button", { class: "secondary small", disabled: page >= pages, text: "Next →", onclick: () => { page++; load(); } }),
  );
}

function landing() {
  const sellHref = !user ? "/register" : "/seller";
  return [
    el("section", { class: "hero" },
      el("h1", { text: "Shop from independent sellers" }),
      el("p", { text: "Discover products from verified stores, apply platform coupons, and check out securely." }),
      el("div", { class: "features" },
        el("span", { text: "Verified sellers" }), el("span", { text: "Prices checked on the server" }),
        el("span", { text: "Simulated test cards only" })),
      el("div", { class: "cta" },
        el("a", { href: "#shop", class: "btn", text: "Shop now" }),
        hasRole(user, "admin") || hasRole(user, "finance_officer") ? null
          : el("a", { href: sellHref, class: "btn ghost", text: "Start selling" }))),
    el("section", { class: "steps" },
      [["1", "Find a product", "Search the catalog of published products from verified stores."],
       ["2", "Check out", "Add a coupon, choose a test card, and see the exact total before you pay."],
       ["3", "Track delivery", "Follow your order from paid to shipped, then confirm delivery."]]
        .map(([n, t, d]) => el("div", { class: "card step" }, el("span", { class: "num", text: n }),
          el("div", {}, el("h3", { text: t }), el("p", { text: d }))))),
  ];
}

(async () => {
  user = await renderNav();
  const search = el("form", { class: "search", role: "search", onsubmit: (e) => { e.preventDefault(); page = 1; load(); } },
    el("input", { id: "q", type: "search", placeholder: "Search products…", maxlength: "100", "aria-label": "Search products" }),
    el("button", { type: "submit", text: "Search" }));
  app.replaceChildren(...landing(),
    el("div", { class: "section-head", id: "shop" }, el("h2", { text: "All products" }),
      el("span", { class: "muted", id: "count" })),
    search, el("div", { id: "results", class: "stack" }), el("div", { id: "pager", class: "row" }));
  document.getElementById("results").style.marginTop = "16px";
  load();
})();
