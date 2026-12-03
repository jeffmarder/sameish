"use strict";
// Sameish review UI. All machine data is inserted as text, never as HTML.


const S = {
  session: null, view: "open", area: "all", search: "", selected: null,
  checked: new Set(), details: new Map(),
};

// ---------- helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const $ = (id) => document.getElementById(id);
const L = () => S.session.left.hostname;
const R = () => S.session.right.hostname;
const shortTitle = (t) => t.replace(/^~\/(\.config|\.local\/bin|\.local\/share\/flatpak\/overrides)\//, "");
const OVERRIDES = "~/.local/share/flatpak/overrides/";
const sideName = (side) => (side === "left" ? L() : R());
const other = (side) => (side === "left" ? "right" : "left");
// A snapshot (or a saved inventory) can be copied from, never changed.
const readOnly = (side) => !!(S.session.readonly || {})[side];
const READ_ONLY_NOTE = "A snapshot can't be changed: keep it different or ignore it instead";
// "Use SIDE's" changes the other machine.
const blockedUse = (side) => readOnly(other(side));

async function api(path, body) {
  // The session cookie (HttpOnly, SameSite=Strict) authenticates; X-Sameish proves the request
  // comes from this page, since a cross-site page can't set custom headers.
  const opts = { headers: { "X-Sameish": "1" }, credentials: "same-origin" };
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  const data = await res.json().catch(() => ({ error: res.statusText }));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

let toastTimer;
function toast(msg, error = false) {
  const t = $("toast");
  t.textContent = msg;
  t.className = "toast" + (error ? " error" : "");
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), error ? 6000 : 2200);
}

// ---------- item vocabulary ----------
const AREAS = [
  ["all", "Everything"], ["drift", "Drifted since last sync"], ["package", "Packages"], ["irreconcilable", "↳ Can't reconcile"], ["flatpak", "Flatpak apps"], ["bin", "Programs"], ["home", "Settings"], ["dconf", "GSettings"],
  ["service", "Services"], ["stow", "Stow links"],
];
const VIEWS = [
  ["open", "To review"], ["changed", "Changed since decided"], ["planned", "Planned"],
  ["accepted", "Kept different"], ["ignored", "Ignored"], ["any", "All items"],
];

// The same program through different package managers: nothing to apply, only worth knowing.
function installedDifferently(item) {
  return item.state === "other-manager" || item.state.startsWith("twice-on-");
}

// Programs installed by hand, and programs installed differently, get no "use" buttons.
function noUse(item) {
  return item.area === "bin" || installedDifferently(item);
}

const INSTALL_KIND = { package: "distribution package", flatpak: "Flatpak", bin: "program in ~/.local/bin" };

function installText(r) {
  return r.kind === "flatpak" ? `the Flatpak ${r.label} (${r.id})` : r.kind === "bin" ? r.label : `the package ${r.label}`;
}

function sideOf(item) {
  const m = item.state.match(/(left|right)$/);
  return m ? m[1] : null;
}

const FAMILY = { arch: "Arch Linux", fedora: "Fedora", gentoo: "Gentoo" };

function reconcilability(item) {
  const status = (item.detail.availability && item.detail.availability.status) || "unknown";
  if (item.detail.distro_specific && item.detail.distro_specific.length &&
      (item.detail.distro_specific_strong || !["same-name", "other-name"].includes(status))) return "distro-specific";
  return status;
}

// [label, rank]: actionable groups first, irreconcilable ones last.
function packageGroup(item) {
  const side = sideOf(item), dest = sideName(other(side));
  switch (reconcilability(item)) {
    case "same-name": return [`Only on ${sideName(side)} — installable on ${dest}`, 1];
    case "other-name": return [`Only on ${sideName(side)} — installable on ${dest} under another name`, 2];
    case "possible": return [`Only on ${sideName(side)} — maybe available on ${dest}`, 3];
    case "not-available": return [`Only on ${sideName(side)} — not in ${dest}'s repositories`, 7];
    case "distro-specific": return [`Only on ${sideName(side)} — specific to ${FAMILY[item.detail.source_family] || sideName(side)}`, 8];
    default: return [`Only on ${sideName(side)} — availability unknown`, 6];
  }
}

function groupLabel(item) {
  return groupInfo(item)[0];
}

function driftLabel(item) {
  const d = item.detail.drift;
  if (!d) return null;
  if (d.changed === "both") return "Changed on both machines since last sync";
  return `${d.removed ? "Removed" : "Changed"} on ${sideName(d.changed)} since last sync`;
}

function groupInfo(item) {
  const dl = driftLabel(item);
  if (dl) return [dl, item.detail.drift.changed === "both" ? 0 : 0.5];
  const s = item.state;
  const side = sideOf(item);
  if (item.area === "package") {
    if (s.startsWith("only-")) return packageGroup(item);
    if (s.startsWith("renamed-on-") || s === "chosen-both-renamed") return ["Same software, different names", 4];
    if (s === "other-manager") return ["Same program, installed differently", 4.5];
    if (s.startsWith("twice-on-")) return [`Installed more than one way on ${sideName(side)}`, 8];
    if (s.startsWith("possible-on-")) return ["Possibly the same software", 5];
    if (s.startsWith("dependency-on-")) return ["Installed on both, chosen on one", 9];
  }
  if (item.area === "home" && areaOf(item) === "flatpak")
    return s === "differs" ? ["Permission overrides that differ", 2] : [`Permission overrides only on ${sideName(side)}`, 3];
  if (item.area === "home" && areaOf(item) === "bin") return s === "differs" ? ["Scripts that differ", 1] : [`Scripts only on ${sideName(side)}`, 2];
  if (item.area === "home") {
    if (s === "differs") return ["Different on each machine", 1];
    return [`Only on ${sideName(side)}`, 2];
  }
  if (item.area === "flatpak") return [`Only on ${sideName(side)}`, 1];
  if (item.area === "dconf") return s === "differs" ? ["Different on each machine", 1] : [`Set only on ${sideName(side)}`, 2];
  if (item.area === "bin") return [`Programs only on ${sideName(side)} — installed by hand`, 3];
  if (item.area === "service") return [`Enabled only on ${sideName(side)}`, 1];
  if (item.area === "stow") return [`Linked only on ${sideName(side)}`, 1];
  return [s, 99];
}

const AREA_LABEL = { package: "Packages", flatpak: "Flatpak apps", bin: "Programs", home: "Settings", dconf: "GSettings", service: "Services", stow: "Stow links" };

// Scripts in ~/.local/bin are home items (compared and copied like settings) but listed with programs.
// Flatpak permission overrides are home items too, listed with Flatpak apps.
function areaOf(item) {
  if (item.area !== "home") return item.area;
  if (item.title.startsWith("~/.local/bin/")) return "bin";
  if (item.title.startsWith(OVERRIDES)) return "flatpak";
  return "home";
}

// Where a Flatpak app is installed on one machine: "Bottles · flathub", plus "for your user" if so.
function flatpakInstalls(item, side) {
  return ((item[side] || {}).installed) || [];
}

function overrideApp(item) {
  const name = item.title.slice(OVERRIDES.length);
  return name === "global" ? "all apps" : name;
}

function flatpakWhere(e) {
  return e.installation === "user" ? "for your user" : "system-wide";
}

function metaLine(item) {
  const base = metaLineBase(item);
  const maybe = ((item.detail || {}).maybe_also || [])[0];
  if (!maybe || !item.state.startsWith("only-")) return base;
  return (base ? base + " · " : "") + `maybe the ${INSTALL_KIND[maybe.kind]} ${maybe.label} on ${sideName(maybe.side)}`;
}

function metaLineBase(item) {
  const d = item.detail || {};
  if (item.area === "package") {
    if (item.state === "chosen-both-renamed") return "chosen on both machines";
    if (item.state === "other-manager") return `${INSTALL_KIND[item.left.kind]} · ${INSTALL_KIND[item.right.kind]}`;
    if (item.state.startsWith("twice-on-")) return item[sideOf(item)].installs.map((r) => INSTALL_KIND[r.kind]).join(" + ");
    if (item.state.startsWith("only-")) {
      const av = d.availability || {};
      const r = reconcilability(item);
      if (r === "distro-specific") return d.distro_specific[0];
      if (r === "other-name") return "as " + av.candidates.join(", ");
      if (r === "possible") return "maybe " + av.candidates.slice(0, 3).join(", ");
      if (r === "unknown" && av.reason) return av.reason;
      return null;
    }
    if (d.candidates && d.candidates.length && !item.state.startsWith("dependency-on-"))
      return (item.state.startsWith("possible") ? "maybe " : "as ") + d.candidates.slice(0, 3).join(", ");
    if (item.state.startsWith("dependency-on-")) return `a dependency on ${sideName(item.state.slice(14))}`;
    return null;
  }
  if (item.area === "flatpak") {
    const e = flatpakInstalls(item, sideOf(item))[0];
    if (!e) return null;
    return [e.name, e.origin, e.installation === "user" ? "for your user" : null].filter(Boolean).join(" · ");
  }
  if ((item.area === "home" || item.area === "dconf") && item.state === "differs") {
    const parts = [];
    const noun = item.area === "dconf" ? "value" : "file", n = (d.changed || []).length;
    if (n) parts.push(d.changed[0] === "" ? "content differs" : `${n} ${noun}${n === 1 ? " differs" : "s differ"}`);
    if (d.only_left && d.only_left.length) parts.push(`${d.only_left.length} only on ${L()}`);
    if (d.only_right && d.only_right.length) parts.push(`${d.only_right.length} only on ${R()}`);
    if (item.sub_decisions) parts.push(`${item.sub_decisions} choice${item.sub_decisions === 1 ? "" : "s"} made inside`);
    return parts.join(" · ");
  }
  return null;
}

function decisionPill(item) {
  const d = item.decision;
  if (item.view === "changed") return h("span", { class: "pill warn", title: "Something changed since you decided" }, "changed");
  if (!d) return item.sub_decisions ? h("span", { class: "pill" }, "partly decided") : null;
  if (d.action === "use") {
    const side = d.source === S.session.left.machine_key ? "left" : "right";
    return h("span", { class: `pill ${side}` }, `use ${sideName(side)}`);
  }
  return h("span", { class: "pill" }, d.action === "different" ? "keep different" : "ignored");
}

// Contextual wording for "use left/right" so removal is never hidden behind "use".
function useLabels(item) {
  const s = item.state;
  const side = sideOf(item);
  if (s.startsWith("only-") || s.startsWith("linked-only-")) {
    const has = side, lacks = other(side);
    let noun = item.area === "service" ? "Enable" : item.area === "stow" ? "Link" : ["package", "flatpak"].includes(item.area) ? "Install"
      : item.area === "dconf" ? "Set" : "Copy";
    const av = item.detail.availability;
    if (item.area === "package" && av && av.status === "other-name" && av.candidates.length === 1) noun = `Install ${av.candidates[0]}`;
    const undo = item.area === "service" ? "Disable" : item.area === "stow" ? "Unlink" : item.area === "dconf" ? "Reset" : "Remove";
    return {
      [has]: `${noun} on ${sideName(lacks)}`,
      [lacks]: `${undo} on ${sideName(has)}`,
    };
  }
  return { left: `Use ${L()}'s`, right: `Use ${R()}'s` };
}

// ---------- rendering ----------
function irreconcilable(i) {
  return i.area === "package" && i.state.startsWith("only-") &&
    ["distro-specific", "not-available"].includes(reconcilability(i));
}

function inArea(i, area) {
  if (area === "all") return true;
  if (area === "irreconcilable") return irreconcilable(i);
  if (area === "drift") return !!i.detail.drift;
  return areaOf(i) === area;
}

function visibleItems() {
  const q = S.search.toLowerCase();
  return S.session.items.filter((i) =>
    (S.view === "any" || i.view === S.view) &&
    inArea(i, S.area) &&
    (!q || i.title.toLowerCase().includes(q) || (metaLine(i) || "").toLowerCase().includes(q)));
}

function renderHeader() {
  const s = S.session;
  $("machines").replaceChildren(
    h("span", { class: "machine left" }, h("span", { class: "dot left" }), s.left.hostname, " ", h("small", {}, s.left.os_name)),
    h("span", { class: "swap" }, "⇄"),
    h("span", { class: "machine right" }, h("span", { class: "dot right" }), s.right.hostname, " ", h("small", {}, s.right.os_name)),
  );
  const n = (v) => s.items.filter((i) => i.view === v).length;
  // Planned items, plus choices inside items that would still change something (server-side:
  // choices already carried out or overridden aren't counted).
  const planned = n("planned") + s.items.reduce((a, i) => a + (i.view === "planned" ? 0 : i.sub_pending || 0), 0)
    + (s.unstow || []).length;
  $("planbtn").textContent = planned ? `Plan & apply (${planned})` : "Plan & apply";
  $("progress").replaceChildren(...[
    h("span", {}, h("b", {}, n("open")), " to review"),
    n("changed") ? h("span", {}, h("b", {}, n("changed")), " changed") : null,
    h("span", {}, h("b", {}, planned), " planned"),
    h("span", {}, h("b", {}, s.meter ? s.meter.total.same : s.same.home + s.same.packages + (s.same.flatpak || 0) + (s.same.dconf || 0)), " already the same"),
  ].filter(Boolean));
}

function renderSidebar() {
  const items = S.session.items;
  const overview = S.mode === "overview";
  const pct = S.session.meter && S.session.meter.total.percent;
  // Choosing a view or area while the overview is open goes back to the review.
  const toReview = (fn) => () => { fn(); if (S.mode === "overview") leaveOverview(() => { render(); renderDetail(null); }); else render(); };
  const nav = [h("button", { class: "navitem overviewnav" + (overview ? " active" : ""), onclick: openOverview },
    h("span", {}, "Overview"), h("span", { class: "count" }, pct === null || pct === undefined ? "" : `${pct}%`))];
  nav.push(h("h4", {}, "Review"));
  for (const [v, label] of VIEWS) {
    const count = v === "any" ? items.length : items.filter((i) => i.view === v).length;
    if (!count && !["open", "planned"].includes(v)) continue;
    nav.push(h("button", { class: "navitem" + (S.view === v && !overview ? " active" : ""), onclick: toReview(() => { S.view = v; }) },
      h("span", {}, label), h("span", { class: "count" }, count)));
  }
  nav.push(h("h4", {}, "Areas"));
  for (const [a, label] of AREAS) {
    const count = items.filter((i) => inArea(i, a) && (S.view === "any" || i.view === S.view)).length;
    // The Stow area lists only packages linked on one machine; its panel shows every linked package.
    const pick = a === "stow" ? toReview(() => {}) : toReview(() => { S.area = a; });
    const onclick = a === "stow" ? () => { if (S.mode === "overview") leaveOverview(openStowPanel); else openStowPanel(); } : pick;
    nav.push(h("button", { class: "navitem" + (S.area === a && !overview ? " active" : ""), onclick },
      h("span", {}, label), h("span", { class: "count" }, count)));
  }
  $("sidebar").replaceChildren(...nav);
}

function stowSummary() {
  if (S.area !== "stow") return null;
  const st = S.session.stow || {};
  const sides = ["left", "right"].map((side) => {
    const pkgs = (st[side] || {}).packages || [];
    return h("div", {}, h("span", { class: `dot ${side}` }), " ", h("b", {}, sideName(side)), ": ",
      pkgs.length ? pkgs.join(", ") : h("span", { class: "sub" }, "none"));
  });
  return h("div", { class: "stowsummary" }, h("div", { class: "sub" }, "Linked Stow packages"), ...sides,
    h("button", { class: "ghost", onclick: openStowPanel }, "Stop using Stow…"));
}

function renderList() {
  const items = visibleItems();
  if (!items.length) {
    $("list").replaceChildren(...[stowSummary(), h("div", { class: "empty" },
      S.view === "open" ? "Nothing left to review here. " : "No items.",
      S.view === "open" ? h("div", {}, "≈") : null)].filter(Boolean));
    renderBulk();
    return;
  }
  const groups = new Map();
  const AREA_RANK = { package: 0, flatpak: 1, bin: 2, home: 3, dconf: 4, service: 5, stow: 6 };
  for (const i of items) {
    const [label, rank] = groupInfo(i);
    const g = (S.area === "all" ? AREA_LABEL[areaOf(i)] + " — " : "") + label;
    // Drift since the last sync is what a returning user wants first, whatever the area.
    if (!groups.has(g)) groups.set(g, { rank: (i.detail.drift ? -1000 : 0) + AREA_RANK[areaOf(i)] * 100 + rank, items: [] });
    groups.get(g).items.push(i);
  }
  const out = [stowSummary()].filter(Boolean);
  const ordered = [...groups.entries()].sort((a, b) => a[1].rank - b[1].rank);
  for (const [label, { items: group }] of ordered) {
    const all = group.every((i) => S.checked.has(i.key));
    const [area, ...rest] = S.area === "all" ? label.split(" — ") : [null, label];
    out.push(h("div", { class: "group" },
      h("input", { type: "checkbox", checked: all, "aria-label": `Select all: ${label}`, onclick: (e) => {
        for (const i of group) e.target.checked ? S.checked.add(i.key) : S.checked.delete(i.key);
        renderList();
      } }),
      h("span", { class: "glabel", title: label }, area ? h("span", { class: "area" }, area) : null,
        h("span", {}, rest.join(" — "))),
      h("span", { class: "count" }, group.length)));
    for (const i of group) {
      const meta = metaLine(i);
      out.push(h("div", {
        class: "row" + (S.selected === i.key ? " selected" : ""), tabindex: 0, "data-key": i.key,
        onclick: (e) => { if (e.target.tagName !== "INPUT") select(i.key); },
      },
        h("input", { type: "checkbox", checked: S.checked.has(i.key), "aria-label": `Select ${i.title}`,
          onclick: () => { S.checked.has(i.key) ? S.checked.delete(i.key) : S.checked.add(i.key); renderBulk(); renderGroupsOnly(); } }),
        h("div", { class: "title" + (["home", "dconf"].includes(i.area) ? " mono" : "") }, shortTitle(i.title), driftTag(i), stowTags(i),
          meta ? h("span", { class: "meta" }, meta) : null),
        decisionPill(i)));
    }
  }
  $("list").replaceChildren(...out);
  renderBulk();
}

function renderGroupsOnly() { renderList(); }

function renderBulk() {
  const n = S.checked.size;
  const bar = $("bulk");
  bar.hidden = n === 0;
  if (!n) return;
  const keys = [...S.checked];
  const suggestions = keys.map((k) => S.session.items.find((i) => i.key === k)).filter((i) => i && suggestedSide(i));
  bar.replaceChildren(
    h("span", { class: "n" }, `${n} selected`),
    suggestions.length ? h("button", { class: "suggested", title: "Carry each one-sided change over to the other machine",
      onclick: () => followSuggestions(suggestions) }, `Follow suggestions (${suggestions.length})`) : null,
    h("button", { class: "use-left", disabled: blockedUse("left"), title: blockedUse("left") ? READ_ONLY_NOTE : null,
      onclick: () => decide(keys, "use", "left") }, `Use ${L()}'s`),
    h("button", { class: "use-right", disabled: blockedUse("right"), title: blockedUse("right") ? READ_ONLY_NOTE : null,
      onclick: () => decide(keys, "use", "right") }, `Use ${R()}'s`),
    h("button", { onclick: () => decide(keys, "different") }, "Keep different"),
    h("button", { onclick: () => decide(keys, "ignore") }, "Ignore"),
    h("button", { class: "ghost", onclick: () => decide(keys, "clear") }, "Clear"),
    h("button", { class: "ghost", onclick: () => { S.checked.clear(); renderList(); } }, "✕"),
  );
}

function suggestedSide(item) {
  const d = item.detail.drift;
  return d && d.changed !== "both" && !blockedUse(d.changed) ? d.changed : null;
}

function driftBanner(item) {
  const d = item.detail.drift;
  if (!d) return null;
  const since = String(d.agreed_at || "").slice(0, 10);
  if (d.changed === "both")
    return h("div", { class: "banner warn" }, h("div", {}, h("b", {}, "Changed on both machines"),
      ` since you last agreed on ${since}. Look closer and pick the version you want.`));
  const who = sideName(d.changed), labels = useLabels(item);
  return h("div", { class: `banner ${d.changed}` }, h("span", { class: `dot ${d.changed}`, style: "margin-top:5px" }),
    h("div", {}, h("b", {}, `${d.removed ? "Removed" : "Changed"} on ${who}`),
      ` since you last agreed on ${since}; the other machine still has the agreed version. `,
      `Suggested: `, h("b", {}, labels[d.changed]), d.removed ? " (a removal — it only happens with --allow-removals)." : "."));
}

function stowOf(item, side) {
  const v = item[side];
  return v && v.stow ? v.stow : null;
}

function driftTag(item) {
  const d = item.detail.drift;
  if (!d) return null;
  if (d.changed === "both") return h("span", { class: "tag warn", title: "Both machines changed it since you last agreed" }, "conflict");
  return h("span", { class: `tag ${d.changed}`, title: `Since ${String(d.agreed_at || "").slice(0, 10)}` },
    `${d.removed ? "removed" : "changed"} on ${sideName(d.changed)}`);
}

function stowTags(item) {
  if (item.area !== "home") return null;
  return ["left", "right"].filter((s) => stowOf(item, s)).map((s) =>
    h("span", { class: `tag ${s}`, title: `Managed by GNU Stow on ${sideName(s)}` }, `Stow on ${sideName(s)}`));
}

function stowBanners(item) {
  if (item.area !== "home") return [];
  return ["left", "right"].filter((s) => stowOf(item, s)).map((s) => {
    const st = stowOf(item, s);
    const what = st.source
      ? [`package `, h("b", {}, st.package), `, source `, h("span", { class: "mono" }, st.source)]
      : [`${st.files.length} file${st.files.length === 1 ? "" : "s"} here: `, h("span", { class: "mono" }, st.files.join(", "))];
    return h("div", { class: `banner ${s}` }, h("span", { class: `dot ${s}`, style: "margin-top:5px" }),
      h("div", {}, h("b", {}, `Managed by Stow on ${sideName(s)}`), " — ", ...what,
        h("div", {}, `Sameish compares the source's content. Changes on ${sideName(s)} are written to the source file in your dotfiles, never through the link; removing it is left to you.`),
        h("div", { class: "stowexit" }, ...(st.package ? [unstowControl(s, st.package)]
          : (st.packages || []).length ? st.packages.map((p) => unstowControl(s, p))
          : [h("button", { class: "ghost", onclick: openStowPanel }, "Stop using Stow…")]))));
  });
}

// ---------- stopping Stow ----------
function unstowDecision(side, pkg) {
  return (S.session.unstow || []).find((u) => u.side === side && u.package === pkg);
}

function unstowControl(side, pkg) {
  if (readOnly(side)) return h("span", { class: "sub" }, `${sideName(side)} is a snapshot: nothing to stop there.`);
  const d = unstowDecision(side, pkg);
  if (d) return h("span", {}, h("span", { class: `pill ${side}` }, "planned"),
    ` Stop using Stow for “${pkg}” on ${sideName(side)}. `,
    h("button", { class: "ghost", onclick: () => clearUnstow(d.key) }, "Clear"));
  return h("button", { class: `use-${side}`, title: "Each link becomes a real copy of its file; your dotfiles repo is left as it is",
    onclick: () => decideUnstow(side, pkg) }, `Stop using Stow for “${pkg}” on ${sideName(side)}`);
}

async function decideUnstow(side, pkg) {
  try {
    await api("/api/decide", { action: "unstow", source: side, package: pkg });
    await reload(); render(); rerenderDetail();
    toast(`Planned: stop using Stow for ${pkg} on ${sideName(side)}`);
  } catch (e) { toast(e.message, true); }
}

async function clearUnstow(key) {
  try {
    await api("/api/decide", { action: "clear", items: [{ key }] });
    await reload(); render(); rerenderDetail();
  } catch (e) { toast(e.message, true); }
}

function rerenderDetail() {
  const item = S.selected && S.session.items.find((i) => i.key === S.selected);
  renderDetail(item || null, item ? S.details.get(S.selected) || null : undefined);
}

function openStowPanel() {
  S.area = "stow"; S.selected = null;
  history.replaceState(null, "", location.pathname);
  render(); renderDetail(null);
}

function stowPanel() {
  const st = S.session.stow || {};
  const box = h("div", { class: "card stowpanel" }, h("header", {}, "Stop using Stow"));
  const body = h("div", { class: "body" }, h("p", { class: "note" },
    "Each link in the package becomes a real copy of the file it points to, so the setting stays exactly as it is " +
    "and Sameish keeps the machines same-ish from then on. Your dotfiles repo is left as it is; delete it when you're ready."));
  for (const side of ["left", "right"]) {
    const pkgs = (st[side] || {}).packages || [];
    const row = h("div", { class: "stowside" }, h("h3", {}, h("span", { class: `dot ${side}` }), " ", sideName(side),
      h("span", { class: "sub" }, pkgs.length ? ` — linked from ${(st[side].dirs || []).join(", ")}` : " — no Stow packages linked")));
    for (const pkg of pkgs) row.append(h("div", { class: "stowpkg" }, unstowControl(side, pkg)));
    body.append(row);
  }
  box.append(body);
  return box;
}

function statement(item) {
  const s = item.state, side = sideOf(item);
  const d = item.detail || {};
  switch (true) {
    case s === "differs" && item.area === "dconf": return `These GSettings values (dconf) differ between the machines.`;
    case item.area === "dconf": return `Only ${sideName(side)} has GSettings values set here; the other machine uses the defaults.`;
    case s === "differs" && areaOf(item) === "flatpak": return `The Flatpak permission override for ${overrideApp(item)} differs between the machines.`;
    case areaOf(item) === "flatpak" && item.area === "home": return `Only ${sideName(side)} has a Flatpak permission override for ${overrideApp(item)}.`;
    case s === "differs": return `This ${areaOf(item) === "bin" ? "script" : "setting"} exists on both machines with different content.`;
    case areaOf(item) === "bin" && item.area === "home": return `This script exists only on ${sideName(side)}.`;
    case item.area === "home": return `This setting exists only on ${sideName(side)}.`;
    case item.area === "bin": {
      const v = item[side] || {};
      return `${item.title} is in ~/.local/bin only on ${sideName(side)}` +
        (v.status === "link" ? `, as a link to ${v.target}.` : ", a program installed by hand.");
    }
    case s.startsWith("only-") && item.area === "package": {
      const dest = sideName(other(side)), av = d.availability || {};
      const base = `Chosen on ${sideName(side)}; nothing providing it is installed on ${dest}. `;
      switch (reconcilability(item)) {
        case "distro-specific": return base + `It belongs to ${FAMILY[d.source_family] || sideName(side)}'s own tooling, so there is nothing to reconcile — keeping it different is the natural choice.`;
        case "same-name": return base + `${dest}'s repositories have it under the same name.`;
        case "other-name": return base + `${dest}'s repositories have it as ${av.candidates.join(", ")}.`;
        case "possible": return base + `${dest}'s repositories might have it as ${av.candidates.join(" or ")}; check before installing.`;
        case "not-available": return base + `It isn't in ${dest}'s repositories, so it can't be reconciled from there.`;
        default: return base + `Whether ${dest} can install it is unknown${av.reason ? ` (${av.reason})` : ""}.`;
      }
    }
    case s.startsWith("renamed-on-"):
      return `Chosen on ${sideName(other(side))}; ${sideName(side)} has the same software as ${d.candidates.join(", ")}.`;
    case s === "chosen-both-renamed": return `Chosen on both machines under each distribution's own package name.`;
    case s === "other-manager":
      return `${L()} has ${installText(item.left)}; ${R()} has ${installText(item.right)}. ` +
        `The same program, installed differently: same-ish, nothing needs to change.`;
    case s.startsWith("twice-on-"):
      return `${sideName(side)} has this program more than one way: ${item[side].installs.map(installText).join(" and ")}. ` +
        `That can be on purpose; Sameish won't change it.`;
    case s.startsWith("possible-on-"):
      return `Chosen on ${sideName(other(side))}; ${sideName(side)} has ${d.candidates.join(", ")}, which may or may not be the same software.`;
    case s.startsWith("dependency-on-"):
      return `Installed on both machines, but explicitly chosen only on ${sideName(other(side))}.`;
    case item.area === "flatpak": {
      const e = flatpakInstalls(item, side)[0] || {};
      return `${e.name || item.title} is installed as a Flatpak only on ${sideName(side)}` +
        (e.origin ? `, from ${e.origin} (${flatpakWhere(e)}).` : ".");
    }
    case item.area === "service": return `${item.title} is enabled only on ${sideName(side)}.`;
    case item.area === "stow": return `The Stow package “${item.title}” is linked only on ${sideName(side)}.`;
  }
  return s;
}

async function select(key, focus = false) {
  S.selected = key;
  history.replaceState(null, "", "#item=" + encodeURIComponent(key));
  for (const row of document.querySelectorAll(".row")) row.classList.toggle("selected", row.dataset.key === key);
  if (focus) document.querySelector(`.row[data-key="${CSS.escape(key)}"]`)?.focus();
  const item = S.session.items.find((i) => i.key === key);
  if (!item) return renderDetail(null);
  renderDetail(item, null);
  if (!S.details.has(key)) {
    try { S.details.set(key, await api(`/api/item?key=${encodeURIComponent(key)}`)); }
    catch (e) { S.details.set(key, { error: e.message }); }
  }
  if (S.selected === key) renderDetail(item, S.details.get(key));
}

function renderDetail(item, detail) {
  const pane = $("detail");
  if (!item && S.area === "stow") {
    pane.replaceChildren(h("div", { class: "dhead" }, h("h2", {}, "Stow")), stowPanel());
    return;
  }
  if (!item) {
    pane.replaceChildren(h("div", { class: "placeholder" }, h("div", { class: "big" }, "≈"),
      "Pick an item to see how the machines differ.",
      h("div", { class: "hint", style: "justify-content:center" },
        h("span", {}, h("kbd", {}, "j"), " ", h("kbd", {}, "k"), " move"),
        h("span", {}, h("kbd", {}, "x"), " select"),
        h("span", {}, h("kbd", {}, "1"), " ", h("kbd", {}, "2"), " use machine"),
        h("span", {}, h("kbd", {}, "d"), " keep different"),
        h("span", {}, h("kbd", {}, "i"), " ignore"),
        h("span", {}, h("kbd", {}, "s"), " follow suggestion"),
        h("span", {}, h("kbd", {}, "/"), " filter"),
        h("span", {}, h("kbd", {}, "o"), " overview"))));
    return;
  }
  const labels = useLabels(item);
  const d = item.decision;
  const on = (action, side) => d && d.action === action &&
    (!side || d.source === S.session[side].machine_key) && item.view !== "changed";
  const parts = [
    h("div", { class: "dhead" }, h("h2", { class: ["home", "dconf"].includes(item.area) ? "mono" : "" }, item.title),
      h("div", { class: "key mono" }, item.key)),
    h("p", { class: "statement" }, statement(item)),
    driftBanner(item),
    ...stowBanners(item),
    h("div", { class: "actions" },
      // Programs installed by hand can't be copied or removed by Sameish: no "use" buttons.
      noUse(item) ? null : h("button", { class: "use-left" + (on("use", "left") ? " on" : "") + (suggestedSide(item) === "left" ? " suggested" : ""),
        disabled: blockedUse("left") && !on("use", "left"), title: blockedUse("left") ? READ_ONLY_NOTE : null,
        onclick: () => decide([item.key], "use", "left") },
        h("span", { class: "dot left" }), " ", labels.left),
      noUse(item) ? null : h("button", { class: "use-right" + (on("use", "right") ? " on" : "") + (suggestedSide(item) === "right" ? " suggested" : ""),
        disabled: blockedUse("right") && !on("use", "right"), title: blockedUse("right") ? READ_ONLY_NOTE : null,
        onclick: () => decide([item.key], "use", "right") },
        h("span", { class: "dot right" }), " ", labels.right),
      h("button", { class: on("different") ? "on" : "", onclick: () => decide([item.key], "different") },
        installedDifferently(item) ? "Fine as is" : "Keep different"),
      h("button", { class: on("ignore") ? "on" : "", onclick: () => decide([item.key], "ignore") }, "Ignore"),
      d ? h("button", { class: "ghost", onclick: () => decide([item.key], "clear") }, "Clear decision") : null),
    h("div", { class: "decided" }, decidedText(item)),
  ];
  if (detail === null) parts.push(h("div", { class: "spinner" }, "Looking closer…"));
  else if (detail.error) parts.push(h("div", { class: "errors" }, detail.error));
  else if (item.area === "home" || item.area === "dconf") parts.push(...homeDetail(item, detail));
  else if (installedDifferently(item)) parts.push(installsDetail(item));
  else if (item.area === "package") parts.push(packageDetail(item, detail), maybeCard(item));
  else if (item.area === "flatpak") parts.push(flatpakDetail(item), maybeCard(item));
  else if (item.area === "stow") parts.push(h("div", { class: "stowexit" }, unstowControl(sideOf(item), item.title)));
  else if (item.area === "bin") parts.push(h("div", { class: "card" }, h("header", {}, "Installed by hand"),
    h("div", { class: "body" }, h("ul", { class: "evidence" },
      h("li", {}, "Programs in ~/.local/bin are compared by name only, so a newer version on one machine isn't a difference."),
      h("li", {}, `Sameish can't tell how it was installed, so it doesn't copy or remove programs. Install it the same way on ${sideName(other(sideOf(item)))}, or keep it different.`),
      h("li", {}, "Scripts (text files starting with #!) are different: they're compared and copied like settings.")))));
  pane.replaceChildren(...parts.filter(Boolean));
}

function decidedText(item) {
  const d = item.decision;
  if (item.view === "changed")
    return h("span", { class: "warn" }, "Something changed on one of the machines since you decided. Review it again.");
  if (!d) return item.sub_decisions ? `${item.sub_decisions} individual choice${item.sub_decisions === 1 ? "" : "s"} (files or keys) below.` : "Not decided yet.";
  if (d.action === "use") {
    const side = d.source === S.session.left.machine_key ? "left" : "right";
    return h("span", {}, "Planned: ", h("b", {}, useLabels(item)[side]), ` · decided ${d.at.slice(0, 10)}. Nothing is applied yet.`);
  }
  return `Decided: ${d.action === "different" ? "keep different" : "ignore"} · ${d.at.slice(0, 10)}`;
}

function homeDetail(item, detail) {
  const out = [];
  if (detail.errors && detail.errors.length) out.push(h("div", { class: "errors" }, detail.errors.join(" · ")));
  if (!detail.files.length) {
    out.push(h("p", { class: "note" }, item.state === "differs"
      ? "No differences in readable content (only excluded, binary or state files differ)."
      : "Nothing readable to show."));
    return out;
  }
  for (const f of detail.files) out.push(fileCard(item, f));
  if (detail.partial) out.push(h("p", { class: "note" }, "Some files were too many or unreadable; this view is partial."));
  return out;
}

function fileCard(item, f) {
  const name = f.name || shortTitle(item.title);
  const sub = { "only-left": `only on ${L()}`, "only-right": `only on ${R()}`, "same-values": "same values, different formatting" }[f.status]
    || (f.kind === "keys" ? `${f.entries.length} key${f.entries.length === 1 ? " differs" : "s differ"}` : f.kind === "binary" ? "binary" : "text differs");
  const card = h("div", { class: "card" }, h("header", {}, h("span", { class: "mono" }, name), h("span", { class: "sub" }, sub),
    fileChoice(item, f)));
  const body = h("div", {});
  if (f.kind === "keys" && f.entries) {
    const prefs = f.entries.filter((e) => !e.state), state = f.entries.filter((e) => e.state);
    if (prefs.length) body.append(keyTable(prefs));
    if (state.length) {
      const det = h("details", { class: "state" }, h("summary", {}, `${state.length} likely app-state key${state.length === 1 ? "" : "s"} (window sizes, recent files, timestamps…)`));
      det.append(keyTable(state));
      body.append(det);
    }
    if (!prefs.length && !state.length) body.append(h("div", { class: "body note" }, "No differing keys."));
  } else if (f.rows) {
    body.append(diffTable(f.rows));
  } else if (f.status === "only-left" || f.status === "only-right") {
    body.append(f.text != null ? diffTable(f.text.split("\n").slice(0, 400).map((l, n) =>
      f.status === "only-left" ? { op: "delete", l, r: null, ln: n + 1 } : { op: "insert", l: null, r: l, rn: n + 1 }))
      : h("div", { class: "body note" }, f.kind === "binary" ? "Binary file." : "Not text."));
  } else {
    body.append(h("div", { class: "body note" }, f.kind === "binary" ? "Binary files differ." : "Differs."));
  }
  card.append(body);
  return card;
}

// One file inside a folder can be chosen on its own ("just this machine's config.toml").
function fileChoice(item, f) {
  if (!f.file_key) return null;
  const whole = item.decision && ["use", "ignore"].includes(item.decision.action);
  const d = f.file_decision;
  const chosen = d && d.action === "use" ? (d.source === S.session.left.machine_key ? "left" : "right") : null;
  const label = (side) => f.status === `only-${side}` ? `Copy to ${sideName(other(side))}`
    : f.status === `only-${other(side)}` ? `Delete on ${sideName(other(side))}` : `Use ${sideName(side)}'s`;
  const box = h("span", { class: "file-choice" });
  if (f.file_decision_stale) box.append(h("span", { class: "warn", title: "The file changed since you chose; choose again" }, "↻ changed"));
  for (const side of ["left", "right"]) {
    const off = whole || (blockedUse(side) && chosen !== side);
    box.append(h("button", {
      class: `use-${side}` + (chosen === side ? " on" : ""), disabled: off,
      title: whole ? "The whole folder is decided; clear that to choose files one by one"
        : off ? READ_ONLY_NOTE : chosen === side ? "Chosen. Click again to undo" : `Only this file: ${label(side).toLowerCase()}`,
      onclick: () => decideFile(f, chosen === side ? "clear" : "use", side),
    }, (chosen === side ? "✓ " : "") + label(side)));
  }
  return box;
}

async function decideFile(f, action, side) {
  try {
    await api("/api/decide", { action, source: side, items: [action === "clear" ? { key: f.file_key } : { key: S.selected, file: f.name }] });
    S.details.delete(S.selected);
    await reload();
    render();
    await select(S.selected);
  } catch (e) { toast(e.message, true); }
}

function keyTable(entries) {
  const t = h("table", { class: "keys" },
    h("colgroup", {}, h("col", { style: "width:34%" }), h("col", { style: "width:33%" }), h("col", { style: "width:33%" })),
    h("thead", {}, h("tr", {}, h("th", {}, "Key"), h("th", { class: "left" }, L()), h("th", { class: "right" }, R()))));
  const tb = h("tbody", {});
  for (const e of entries) {
    const chosen = e.decision && e.decision.action === "use"
      ? (e.decision.source === S.session.left.machine_key ? "left" : "right") : null;
    const cell = (side) => {
      const v = e[side];
      if (e.secret) return h("td", { class: `mono ${side}`, title: "Holds a secret; not copied key by key" }, v == null ? "not set" : v);
      if (blockedUse(side) && chosen !== side) return h("td", { class: `mono ${side}` + (v == null ? " absent" : ""), title: READ_ONLY_NOTE }, v == null ? "not set" : v);
      return h("td", {
        class: `pick mono ${side}` + (v == null ? " absent" : "") + (chosen === side ? " chosen" : ""),
        tabindex: 0, title: `Use ${sideName(side)}'s value for this key`,
        onclick: () => decideSub(e, chosen === side ? "clear" : "use", side),
        onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); ev.target.click(); } },
      }, v == null ? "not set" : v);
    };
    tb.append(h("tr", { class: e.decision_stale ? "stale" : "" }, h("td", { class: "k mono" }, e.key), cell("left"), cell("right")));
  }
  t.append(tb);
  return t;
}

function diffTable(rows) {
  const t = h("table", { class: "diff" },
    h("colgroup", {}, h("col", { style: "width:44px" }), h("col", {}), h("col", { style: "width:1px" }), h("col", { style: "width:44px" }), h("col", {})));
  for (const r of rows) {
    if (r.op === "skip") { t.append(h("tr", { class: "skip" }, h("td", { colspan: 5 }, `⋯ ${r.count} unchanged lines`))); continue; }
    t.append(h("tr", { class: r.op },
      h("td", { class: "n" }, r.ln ?? ""), h("td", { class: "l" }, r.l ?? ""), h("td", { class: "mid" }),
      h("td", { class: "n" }, r.rn ?? ""), h("td", { class: "r" }, r.r ?? "")));
  }
  return t;
}

function packageDetail(item, detail) {
  const p = detail.packages || { left: [], right: [] };
  const col = (side) => {
    const list = p[side];
    const box = h("div", { class: `pkg ${side}` }, h("h3", {}, h("span", { class: `dot ${side}` }), " ", sideName(side)));
    if (!list.length) { box.append(h("div", { class: "none" }, "Not installed")); return box; }
    for (const x of list) {
      const dl = h("dl", {});
      const add = (k, v) => { if (v && (!Array.isArray(v) || v.length)) dl.append(h("dt", {}, k), h("dd", {}, Array.isArray(v) ? v.join(", ") : v)); };
      add("version", x.version); add("about", x.description); add("repository", x.repository);
      add("upstream", x.url); add("programs", x.bins); add("apps", x.apps.map((a) => a.replace(/\.desktop$/, "")));
      add("status", x.classification === "selected" ? "chosen by you" : x.classification === "dependency" ? "installed as a dependency" : x.classification);
      box.append(h("div", { class: "name" }, x.name), dl);
    }
    return box;
  };
  const wrap = h("div", {}, h("div", { class: "pkgs" }, col("left"), col("right")));
  const ds = item.detail.distro_specific || [];
  if (ds.length) wrap.append(h("div", { class: "card" }, h("header", {}, `Specific to ${FAMILY[item.detail.source_family] || "its distribution"}`),
    h("div", { class: "body" }, h("ul", { class: "evidence" }, ds.map((e) => h("li", {}, e))))));
  const av = item.detail.availability;
  if (av) {
    const dest = sideName(other(item.state.startsWith("possible-on-") ? other(sideOf(item)) : sideOf(item)));
    const lines = av.candidates && av.candidates.length
      ? [h("li", {}, `${av.status === "same-name" ? "Same name" : av.status === "other-name" ? "Found as" : "Maybe"}: `, h("b", {}, av.candidates.join(", "))),
        ...(av.evidence || []).map((e) => h("li", {}, e))]
      : [h("li", {}, av.status === "not-available" ? "No matching package by name, program or upstream project." : (av.reason || "Not looked up."))];
    wrap.append(h("div", { class: "card" }, h("header", {}, `In ${dest}'s repositories`),
      h("div", { class: "body" }, h("ul", { class: "evidence" }, lines))));
  }
  const cp = counterpartCard(item);
  if (cp) wrap.append(cp);
  const ev = (item.detail && item.detail.evidence) || [];
  if (ev.length) wrap.append(h("div", { class: "card" }, h("header", {}, "Why these match"),
    h("div", { class: "body" }, h("ul", { class: "evidence" }, ev.map((e) => h("li", {}, e))))));
  return wrap;
}

// A partly shared name with something installed another way: a hint, never a pairing.
function maybeCard(item) {
  const m = item.detail.maybe_also || [];
  if (!m.length) return null;
  return h("div", { class: "card" }, h("header", {}, "Maybe installed another way"), h("div", { class: "body" },
    h("ul", { class: "evidence" }, m.map((x) => h("li", {}, `${sideName(x.side)} has ${installText(x)}: ${x.evidence.join("; ")}. ` +
      "If it's the same program, “Keep different” records that it's fine as is.")))));
}

function installsDetail(item) {
  const col = (side) => {
    const v = item[side];
    const refs = !v ? [] : v.installs || [v];
    const box = h("div", { class: `pkg ${side}` }, h("h3", {}, h("span", { class: `dot ${side}` }), " ", sideName(side)));
    if (!refs.length) box.append(h("div", { class: "none" }, "Not installed this way"));
    for (const r of refs) box.append(h("div", { class: "name" }, r.label), h("dl", {}, h("dt", {}, "as"), h("dd", {}, INSTALL_KIND[r.kind]),
      r.kind === "flatpak" ? h("dt", {}, "app ID") : null, r.kind === "flatpak" ? h("dd", {}, r.id) : null));
    return box;
  };
  return h("div", {}, h("div", { class: "pkgs" }, col("left"), col("right")),
    h("div", { class: "card" }, h("header", {}, "Why Sameish thinks it's one program"), h("div", { class: "body" },
      h("ul", { class: "evidence" }, ...(item.detail.evidence || []).map((e) => h("li", {}, e)),
        h("li", {}, "Updates, settings and sandboxing can differ between the two ways of installing it.")))));
}

function flatpakDetail(item) {
  const col = (side) => {
    const box = h("div", { class: `pkg ${side}` }, h("h3", {}, h("span", { class: `dot ${side}` }), " ", sideName(side)));
    const list = flatpakInstalls(item, side);
    if (!list.length) { box.append(h("div", { class: "none" }, "Not installed")); return box; }
    for (const e of list) {
      const dl = h("dl", {});
      const add = (k, v) => { if (v) dl.append(h("dt", {}, k), h("dd", {}, v)); };
      add("version", e.version); add("remote", e.origin); add("remote URL", e.origin_url);
      add("branch", e.branch); add("installed", flatpakWhere(e));
      box.append(h("div", { class: "name" }, e.name || item.title), dl);
    }
    return box;
  };
  const dest = sideName(other(sideOf(item)));
  return h("div", {}, h("div", { class: "pkgs" }, col("left"), col("right")),
    h("div", { class: "card" }, h("header", {}, "Installing it elsewhere"), h("div", { class: "body" },
      h("ul", { class: "evidence" },
        h("li", {}, `The same app ID works on every distribution. When you plan, ${dest} is checked for a remote with the same URL that offers this app.`),
        h("li", {}, "Flatpak asks before installing, and brings the runtime the app needs.")))));
}

// Which side chose the package, and which side needs a counterpart.
function counterpartSides(item) {
  const s = item.state, side = sideOf(item);
  if (s.startsWith("only-")) return [side, other(side)];
  if (s.startsWith("possible-on-") || s.startsWith("renamed-on-")) return [other(side), side];
  return null;
}

function counterpartCard(item) {
  const sides = counterpartSides(item);
  if (!sides) return null;
  const [src, dest] = sides;
  const name = (item[src] || {}).chosen || item.title;
  const d = item.detail;
  const av = d.availability || {};
  const suggested = (av.candidates && av.candidates.length ? av.candidates : d.candidates || []).slice(0, 4);
  const body = h("div", { class: "body" });
  const card = h("div", { class: "card" }, h("header", {}, `Counterpart on ${sideName(dest)}`), body);

  if (d.confirmed) {
    body.append(h("p", { class: "note", style: "margin:0 0 8px" }, "You confirmed: ",
      h("b", {}, name), ` on ${sideName(src)} is the same as `, h("b", {}, suggested.join(", ")), ` on ${sideName(dest)}.`),
      h("button", { class: "ghost", onclick: () => setEquivalence(item, src, name, []) }, "Forget this"));
    return card;
  }
  if (suggested.length) {
    body.append(h("p", { class: "note", style: "margin:0 0 8px" },
      "Is it the same software? Confirming makes Sameish use it from now on (also for other machines)."));
    const row = h("div", { class: "actions" });
    for (const c of suggested)
      row.append(h("button", { onclick: () => setEquivalence(item, src, name, [c]) }, `Yes, it's ${c}`));
    if (suggested.length > 1)
      row.append(h("button", { onclick: () => setEquivalence(item, src, name, suggested) }, "All of these together"));
    body.append(row);
  } else {
    body.append(h("p", { class: "note", style: "margin:0 0 8px" },
      `Nothing found automatically. If ${sideName(dest)} has it under a name Sameish can't guess, find it here; ` +
      `if it has no counterpart, choose “Keep different” above.`));
  }
  const results = h("div", { class: "results" });
  const chosen = new Set();
  const confirmBtn = h("button", { class: "use-" + dest, disabled: true,
    onclick: () => setEquivalence(item, src, name, [...chosen]) }, "Confirm as the same software");
  let timer;
  const input = h("input", { type: "search", class: "picker", placeholder: `Search ${sideName(dest)}'s packages…`,
    oninput: (e) => { clearTimeout(timer); timer = setTimeout(() => runSearch(e.target.value), 300); } });
  async function runSearch(q) {
    if (!q.trim()) { results.replaceChildren(); return; }
    results.replaceChildren(h("div", { class: "spinner" }, "Searching…"));
    try {
      const r = await api(`/api/search?side=${dest}&q=${encodeURIComponent(q)}`);
      const rows = r.results.map((x) => h("label", { class: "result" },
        h("input", { type: "checkbox", checked: chosen.has(x.name), onchange: (e) => {
          e.target.checked ? chosen.add(x.name) : chosen.delete(x.name);
          confirmBtn.disabled = chosen.size === 0;
          confirmBtn.textContent = chosen.size > 1 ? `Confirm these ${chosen.size} as the same software` : "Confirm as the same software";
        } }),
        h("span", { class: "rname mono" }, x.name), x.installed ? h("span", { class: `tag ${dest}` }, "installed") : null,
        h("span", { class: "rdesc" }, x.description || "")));
      results.replaceChildren(...(rows.length ? rows : [h("div", { class: "note" }, "No matches.")]),
        ...(r.error ? [h("div", { class: "errors" }, r.error)] : []));
    } catch (e) { results.replaceChildren(h("div", { class: "errors" }, e.message)); }
  }
  body.append(h("div", { class: "picker-row" }, input, confirmBtn), results);
  return card;
}

async function setEquivalence(item, side, name, names) {
  try {
    S.session = await api("/api/equivalence", { side, name, names });
    S.details.clear();
    render();
    const again = S.session.items.find((i) => i.key === item.key) ||
      S.session.items.find((i) => i.area === "package" && i.key.split(/[:|]/).includes(name));
    if (again) select(again.key); else renderDetail(null);
    toast(names.length ? `Remembered: ${name} = ${names.join(", ")}` : `Forgot the counterpart of ${name}`);
  } catch (e) { toast(e.message, true); }
}

function render() {
  renderHeader();
  renderSidebar();
  renderList();
}

// ---------- actions ----------
async function decide(keys, action, source) {
  try {
    await api("/api/decide", { action, source, items: keys.map((key) => ({ key })) });
    await reload();
    S.checked.clear();
    render();
    if (S.selected) {
      const item = S.session.items.find((i) => i.key === S.selected);
      renderDetail(item, S.details.get(S.selected) || null);
    }
    toast(`${keys.length} item${keys.length === 1 ? "" : "s"}: ${action === "use" ? useLabels(S.session.items.find((i) => i.key === keys[0]) || { state: "" })[source] || "use " + sideName(source) : action}`);
  } catch (e) { toast(e.message, true); }
}

async function followSuggestions(items) {
  try {
    for (const side of ["left", "right"]) {
      const keys = items.filter((i) => suggestedSide(i) === side).map((i) => ({ key: i.key }));
      if (keys.length) await api("/api/decide", { action: "use", source: side, items: keys });
    }
    await reload();
    S.checked.clear();
    render();
    toast(`Following ${items.length} suggestion${items.length === 1 ? "" : "s"}`);
  } catch (e) { toast(e.message, true); }
}

async function decideSub(entry, action, side) {
  try {
    await api("/api/decide", { action, source: side, items: [{ key: entry.sub_key, fingerprint: entry.fingerprint }] });
    S.details.delete(S.selected);
    await reload();
    render();
    await select(S.selected);
  } catch (e) { toast(e.message, true); }
}

async function reload() { S.session = await api("/api/session"); }

// ---------- keyboard ----------
document.addEventListener("keydown", (e) => {
  if (e.target.tagName === "INPUT" && e.target.type === "search") {
    if (e.key === "Escape") { e.target.blur(); }
    return;
  }
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "Escape" && !$("modal").hidden) { $("modal").hidden = true; return; }
  if (S.mode === "overview") {
    if (e.key === "Escape" || e.key === "r") leaveOverview();
    return;
  }
  if (e.key === "o" && S.mode !== "plan" && $("modal").hidden) { openOverview(); return; }
  if (S.mode === "plan" || !$("modal").hidden) return;
  const items = visibleItems();
  const idx = items.findIndex((i) => i.key === S.selected);
  const cur = items[idx];
  const go = (n) => { const next = items[Math.max(0, Math.min(items.length - 1, idx + n))]; if (next) select(next.key, true); };
  switch (e.key) {
    case "j": case "ArrowDown": e.preventDefault(); go(idx < 0 ? 0 : 1); break;
    case "k": case "ArrowUp": e.preventDefault(); go(idx < 0 ? 0 : -1); break;
    case "/": e.preventDefault(); $("search").focus(); break;
    case "x": if (cur) { S.checked.has(cur.key) ? S.checked.delete(cur.key) : S.checked.add(cur.key); renderList(); } break;
    case "1": if (cur && !noUse(cur) && !blockedUse("left")) decideAndAdvance(cur, "use", "left"); break;
    case "2": if (cur && !noUse(cur) && !blockedUse("right")) decideAndAdvance(cur, "use", "right"); break;
    case "d": if (cur) decideAndAdvance(cur, "different"); break;
    case "i": if (cur) decideAndAdvance(cur, "ignore"); break;
    case "s": if (cur && suggestedSide(cur)) decideAndAdvance(cur, "use", suggestedSide(cur)); break;
  }
});

async function decideAndAdvance(item, action, source) {
  const items = visibleItems();
  const idx = items.findIndex((i) => i.key === item.key);
  const next = items[idx + 1] || items[idx - 1];
  await decide([item.key], action, source);
  if (S.view === "open" && next) select(next.key, true);
}

// ---------- plan & apply ----------
const ICON = { ready: "✓", blocked: "✗", "needs-review": "?", unsupported: "–" };

function setMode(mode) {
  S.mode = mode;
  const review = mode === "review";
  document.querySelector(".listpane").hidden = !review;
  $("detail").hidden = !review;
  $("planpane").hidden = mode !== "plan";
  $("overview").hidden = mode !== "overview";
}

async function openPlan() {
  setMode("plan");
  S.plan = null;
  renderPlan();
  try { S.plan = await api(`/api/plan?removals=${S.allowRemovals ? 1 : 0}`); }
  catch (e) { S.plan = { error: e.message, ops: [], notes: [] }; }
  renderPlan();
}

function closePlan() {
  setMode("review");
  render();
}

function renderPlan() {
  const pane = $("planpane");
  const job = S.job && S.job.state !== "idle" ? S.job : null;
  const head = h("div", { class: "planhead" },
    h("button", { class: "ghost", onclick: closePlan, disabled: job && job.state === "running" }, "← Back to review"),
    h("h2", {}, job ? "Applying" : "Plan"), h("span", { class: "spacer" }));
  if (job) {
    pane.replaceChildren(head, ...applyView(job));
    return;
  }
  const p = S.plan;
  head.append(...[
    h("label", {}, h("input", { type: "checkbox", checked: !!S.allowRemovals,
      onchange: (e) => { S.allowRemovals = e.target.checked; openPlan(); } }), "Include removals"),
    h("button", { onclick: openPlan }, "Check again"),
    p && p.terminal ? null :  // applied in another terminal: see terminalCard
    h("button", { class: "primary", disabled: !p || !!p.error || !p.ready, onclick: confirmApply },
      p && p.ready ? `Apply ${p.ready} operation${p.ready === 1 ? "" : "s"}…` : "Apply")].filter(Boolean));
  const parts = [head, h("p", { class: "statement" },
    "Everything your “Use …” decisions would change, checked against each machine just now. Nothing has been changed yet."),
    p && p.terminal ? terminalCard(p) : null];
  if (!p) parts.push(h("div", { class: "spinner" }, "Checking the plan against both machines…"));
  else if (p.error) parts.push(h("div", { class: "errors" }, p.error));
  else if (!p.ops.length) parts.push(h("div", { class: "empty" }, "Nothing planned yet. Choose “Use …”, “Install …” or a key's value on items to plan changes."));
  else {
    for (const side of ["left", "right"]) {
      const ops = p.ops.filter((o) => o.target === side);
      if (!ops.length) continue;
      const ready = ops.filter((o) => o.ready);
      const sudo = ready.filter((o) => o.privileged).length;
      const card = h("div", { class: "plancard" }, h("header", {},
        h("span", { class: `machine ${side}` }, h("span", { class: `dot ${side}` }), sideName(side)),
        h("span", { class: "sub" }, `${ready.length} ready${sudo ? ` · ${sudo} need sudo` : ""}`)));
      for (const o of ops) card.append(opRow(o));
      if (p.installs[side]) card.append(h("div", { class: "installcmd" }, `$ ${p.installs[side]}   — the package manager asks before installing`));
      parts.push(card);
    }
    if (p.notes.length) parts.push(h("ul", { class: "evidence" }, p.notes.map((n) => h("li", {}, n))));
  }
  pane.replaceChildren(...parts.filter(Boolean));
}

// Plans that run commands (package managers, sudo, flatpak…) are applied in a terminal of their
// own, so prompts and output don't mix with the terminal running the server.
function terminalCard(p) {
  const cmd = p.terminal.command;
  const left = p.ops.filter((o) => o.destructive && o.status === "ready" && !o.ready).length;
  const code = h("code", { class: "termcmd" }, cmd);
  const copy = h("button", { onclick: async () => {
    try { await navigator.clipboard.writeText(cmd); toast("Command copied"); }
    catch { getSelection().selectAllChildren(code); toast("Selected: copy it with Ctrl+C"); }
  } }, "Copy");
  const done = h("button", { class: "primary", onclick: async () => {
    done.disabled = true; done.textContent = "Inspecting…";
    try { S.session = await api("/api/refresh", {}); S.details.clear(); render(); toast("Both machines inspected again"); openPlan(); }
    catch (e) { toast(e.message, true); done.disabled = false; done.textContent = "I've run it: check again"; }
  } }, "I've run it: check again");
  return h("div", { class: "banner terminal-apply" },
    h("div", {}, h("b", {}, `Apply ${p.ready} operation${p.ready === 1 ? "" : "s"} in another terminal`),
      " — this plan runs commands that ask questions (sudo, the package manager). ",
      "Open a new terminal and run:"),
    h("div", { class: "termrow" }, code, copy),
    left > 0 ? h("div", { class: "removals-left" }, h("b", {}, `${left} removal${left === 1 ? " is" : "s are"} left out.`),
      " Tick “Include removals” above first if you want ", left === 1 ? "it" : "them",
      " carried out: the command then gets --allow-removals.") : null,
    h("div", { class: "sub" }, "It checks the plan again from your saved decisions, shows it, and asks before changing anything. ",
      "Leave this window open; come back when it's finished."),
    h("div", { class: "row-actions" }, done));
}

function opRow(o) {
  const removal = o.destructive && o.status === "ready" && !o.ready;
  const cls = removal ? "removal" : o.status;
  const item = S.session.items.find((i) => i.key === o.item);
  const label = item ? h("a", { onclick: () => { closePlan(); select(item.key, true); } }, o.summary) : o.summary;
  return h("div", { class: `op ${cls}` },
    h("span", { class: "icon" }, removal ? "!" : ICON[o.status] || "?"),
    h("span", { class: "what" }, label, o.privileged ? h("span", { class: "badge sudo" }, "sudo") : null,
      o.destructive ? h("span", { class: "badge removal" }, "removal") : null),
    removal ? h("span", { class: "why" }, "A removal: turn on “Include removals” to apply it.") :
      o.reason ? h("span", { class: "why" }, o.reason) :
      ["file-write", "keys-patch"].includes(o.kind) && o.params.source ?
        h("span", { class: "why" }, `from ${sideName(o.params.source)} · the current version is backed up first`) :
      o.kind === "file-delete" ? h("span", { class: "why" }, "the current version is backed up first") :
      o.kind === "stow-exit" ? h("span", { class: "why" }, `the sources stay in ${o.params.dir}; nothing is deleted`) : null,
    o.command && o.kind !== "package-install" && o.status === "ready" ? h("span", { class: "cmd" }, `$ ${o.command}`) : null);
}

function confirmApply() {
  const p = S.plan;
  const sudo = p.ops.filter((o) => o.ready && o.privileged).length;
  const modal = $("modal");
  modal.replaceChildren(h("div", { class: "modal", role: "dialog", "aria-modal": "true" },
    h("h3", {}, `Apply ${p.ready} operation${p.ready === 1 ? "" : "s"}?`),
    h("ul", {},
      h("li", {}, "One machine at a time; it stops at the first failure."),
      h("li", {}, "Files are re-checked right before writing and the old version is backed up."),
      sudo ? h("li", {}, h("b", {}, "Package managers and sudo will prompt in the terminal running sameish ui"),
        " — keep it visible and answer there.") : null,
      S.allowRemovals ? h("li", {}, h("b", {}, "Removals are included.")) : null),
    h("div", { class: "row-actions" },
      h("button", { onclick: () => (modal.hidden = true) }, "Cancel"),
      h("button", { class: "primary", onclick: () => { modal.hidden = true; startApply(); } }, "Apply"))));
  modal.hidden = false;
  modal.querySelector(".primary").focus();
}

async function startApply() {
  try {
    S.job = await api("/api/apply", { confirm: "apply", allow_removals: !!S.allowRemovals });
    renderPlan();
    pollApply();
  } catch (e) { toast(e.message, true); }
}

async function pollApply() {
  try { S.job = await api("/api/apply"); } catch (e) { toast(e.message, true); return; }
  renderPlan();
  if (S.job.state === "running") { setTimeout(pollApply, 800); return; }
  await reload();
  S.details.clear();
  render();
  renderPlan();
}

function applyView(job) {
  const lines = job.log.map((l) => h("div", { class: l.startsWith("$ ") ? "cmdline" : l.startsWith("✗") || l.includes("failed") ? "bad" : "" }, l));
  const waiting = job.state === "running" && job.log.length && job.log[job.log.length - 1].startsWith("$ ");
  const out = [];
  if (waiting) out.push(h("div", { class: "banner warn terminal-hint" },
    h("div", {}, h("b", {}, "Waiting for you in the terminal"), " — the command above may be asking for your password or a confirmation.")));
  out.push(h("div", { class: "log" }, lines.length ? lines : "Starting…"));
  if (job.state === "finished") {
    out.push(h("p", { class: "statement" }, job.error ? `Stopped: ${job.error}` :
      `${job.done} done, ${job.failed} failed. Both machines were inspected again.`));
    out.push(h("button", { class: "primary", onclick: () => { S.job = null; closePlan(); } }, "Back to review"));
  }
  return out;
}

// ---------- overview: the same-ish meter and the diary ----------
const SVG_NS = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) el.setAttribute(k, v);
  for (const kid of kids.flat()) if (kid) el.append(kid);
  return el;
}
const plural = (n, one, many) => `${n} ${n === 1 ? one : (many || one + "s")}`;
// Meter segments in drawing order; whatever differs is the empty track.
const SEGMENTS = [
  ["same", "the same"], ["equivalent", "same software, other name"], ["kept", "kept different on purpose"],
  ["unreconcilable", "can't be reconciled"], ["planned", "planned"],
];
const reduceMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

async function openOverview() {
  setMode("overview");
  renderSidebar();
  if (!S.overview) $("overview").replaceChildren(h("div", { class: "spinner" }, "Reading both machines' history…"));
  try { S.overview = await api("/api/overview"); }
  catch (e) { $("overview").replaceChildren(h("div", { class: "errors" }, e.message)); return; }
  renderOverview();
}

function leaveOverview(then) {
  setMode("review");
  render();
  if (then) then();
  else renderDetail(S.selected ? S.session.items.find((i) => i.key === S.selected) : null,
    S.selected ? S.details.get(S.selected) || null : null);
}

function goToItem(key) {
  leaveOverview(() => { S.view = "any"; S.area = "all"; render(); select(key, true); });
}

function goToArea(area) {
  leaveOverview(() => { S.view = "open"; S.area = area; render(); renderDetail(null); });
}

function ring(m) {
  const R = 66, C = 2 * Math.PI * R, total = m.counted || 1;
  const g = svg("g", { transform: "rotate(-90 80 80)" },
    svg("circle", { class: "track", cx: 80, cy: 80, r: R }));
  const segs = [];
  let offset = 0;
  for (const [cls] of SEGMENTS) {
    const n = m[cls];
    if (!n) continue;
    const len = (C * n) / total;
    const c = svg("circle", { class: `seg ${cls}`, cx: 80, cy: 80, r: R,
      "stroke-dasharray": `0 ${C}`, "stroke-dashoffset": "0" });
    segs.push([c, len, offset]);
    g.append(c);
    offset += len;
  }
  const grad = svg("linearGradient", { id: "samegrad", x1: "0", y1: "0", x2: "1", y2: "1" },
    svg("stop", { offset: "0", class: "stop-left" }), svg("stop", { offset: "1", class: "stop-right" }));
  const num = h("div", { class: "num" }, m.percent === null ? "—" : "0%");
  const el = h("div", { class: "ring" }, svg("svg", { viewBox: "0 0 160 160", "aria-hidden": "true" }, svg("defs", {}, grad), g),
    h("div", { class: "center" }, num, h("div", { class: "lbl" }, "same-ish")));
  // Grow the arcs and count up once the ring is on screen (instantly with reduced motion).
  const finish = () => {
    for (const [c, len, off] of segs) {
      c.setAttribute("stroke-dasharray", `${len} ${C - len}`);
      c.setAttribute("stroke-dashoffset", String(-off));
    }
    if (m.percent === null) return;
    if (reduceMotion()) { num.textContent = `${m.percent}%`; return; }
    const t0 = performance.now(), dur = 900;
    const tick = (t) => {
      const k = Math.min(1, (t - t0) / dur), eased = 1 - Math.pow(1 - k, 3);
      num.textContent = `${Math.round(m.percent * eased)}%`;
      if (k < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(() => requestAnimationFrame(finish));
  return el;
}

function bar(m) {
  const total = m.counted || 1;
  const el = h("div", { class: "bar" });
  for (const [cls, label] of SEGMENTS) {
    if (!m[cls]) continue;
    const seg = h("span", { class: `seg ${cls}`, title: `${m[cls]} ${label}` });
    seg.style.setProperty("width", `${(100 * m[cls]) / total}%`);
    el.append(seg);
  }
  return el;
}

function meterHero(meter) {
  const t = meter.total;
  const facts = [
    t.same ? h("span", {}, h("i", { class: "sw same" }), plural(t.same, "thing"), " the same") : null,
    t.equivalent ? h("span", {}, h("i", { class: "sw equivalent" }), `${t.equivalent} the same software under another name`) : null,
    t.kept ? h("span", {}, h("i", { class: "sw kept" }), `${t.kept} kept different on purpose`) : null,
    t.unreconcilable ? h("span", {}, h("i", { class: "sw unreconcilable" }), `${t.unreconcilable} can't be installed on the other machine`) : null,
    t.planned ? h("span", {}, h("i", { class: "sw planned" }), `${t.planned} planned`) : null,
    t.differs ? h("span", {}, h("i", { class: "sw differs" }), `${t.differs} still differ`) : null,
  ].filter(Boolean);
  const headline = t.percent === null ? "Nothing compared yet" :
    t.percent === 100 ? `${L()} and ${R()} are the same, as far as Sameish can tell` :
    [`${L()} and ${R()} are `, h("b", {}, `${t.percent}% same-ish`)];
  const actions = h("div", { class: "heroactions" },
    t.differs ? h("button", { class: "primary", onclick: () => goToArea("all") }, "Review the differences →") : null,
    t.planned ? h("button", { onclick: () => { leaveOverview(); openPlan(); } },
      t.projected !== null ? `Plan & apply: ${t.projected}% after` : "Plan & apply") : null);
  const rows = meter.areas.map((a) => h("button", { class: "arearow", onclick: () => goToArea(a.area), title: `Review ${AREA_LABEL[a.area]}` },
    h("span", { class: "alabel" }, AREA_LABEL[a.area]), bar(a),
    h("span", { class: "acount" }, `${a.same + a.equivalent} of ${a.counted}`),
    h("span", { class: "apct" }, a.percent === null ? "—" : `${a.percent}%`)));
  return h("div", { class: "hero" },
    h("div", { class: "herotop" }, ring(t),
      h("div", { class: "herotext" }, h("h2", {}, headline),
        h("div", { class: "facts" }, facts),
        t.planned && t.projected !== null ? h("p", { class: "projected" },
          `Applying your ${plural(t.planned, "planned change")} would bring this to ${t.projected}%.`) : null,
        t.ignored ? h("p", { class: "sub" }, `${plural(t.ignored, "ignored item")} not counted.`) : null,
        actions)),
    h("div", { class: "areas" }, rows),
    h("p", { class: "footnote" }, "Counted from what this comparison found: chosen packages, Flatpak apps, programs, settings, GSettings, ",
      "services and Stow links. Packages that came with the installer aren't counted.",
      meter.partial ? ` ${plural(meter.partial, "large settings folder")} matched in the part that could be compared.` : ""));
}

// Where a diary entry stands now, in words.
function entryStatus(n, kind, side) {
  const item = n.item ? S.session.items.find((i) => i.key === n.item) : null;
  const theirs = sideName(other(side));
  switch (n.status) {
    case "differs": {
      if (item && item.detail.drift && item.detail.drift.changed === side) return "changed since last sync";
      const owner = item ? sideOf(item) : null;
      if (item && /^(only|linked-only)-/.test(item.state)) return owner === side ? `not on ${theirs}` : `still on ${sideName(owner)}`;
      if (item && item.state.startsWith("possible-on-")) return `maybe on ${theirs}`;
      return `differs on ${theirs}`;
    }
    case "same": return kind === "remove" ? "on neither now" : "✓ on both";
    case "same-ish": return "≈ same software on both";
    case "planned": return "planned";
    case "kept": return "kept different";
    case "ignored": return "ignored";
    case "gone": return "removed since";
    case "gone-both": return "on neither now";
    case "reinstalled": return "back since";
    default: return null;
  }
}

function entryName(n, kind) {
  if (kind === "setting") return shortTitle(n.name).replace(/^~\/\.local\/share\/flatpak\/overrides\//, "");
  return n.name;
}

function chip(n, kind, side) {
  const status = entryStatus(n, kind, side);
  const live = n.item && S.session.items.some((i) => i.key === n.item);
  const attrs = { class: `chip ${n.status || "none"}`, title: live ? `Open ${n.name}` : n.name };
  if (live) attrs.onclick = () => goToItem(n.item);
  return h(live ? "button" : "span", attrs, h("span", { class: "cname" }, entryName(n, kind)),
    status ? h("small", {}, status) : null);
}

const KIND_TEXT = {
  install: ["+", "Installed"], remove: ["−", "Removed"], setting: ["✎", "Settings last changed"],
  program: ["▸", "Programs last changed"], service: ["⏻", "Enabled"], etc: ["✎", "/etc files last changed"],
};

function laneBlocks(events, side) {
  // Package events stay one per command; dated files group by kind for the day.
  const blocks = [], grouped = new Map();
  for (const e of events) {
    if (e.kind === "install" || e.kind === "remove") { blocks.push({ kind: e.kind, names: e.names, command: e.command, others: e.others }); continue; }
    if (!grouped.has(e.kind)) { grouped.set(e.kind, { kind: e.kind, names: [] }); blocks.push(grouped.get(e.kind)); }
    grouped.get(e.kind).names.push(...e.names);
  }
  return blocks.map((b) => {
    const [icon, verb] = KIND_TEXT[b.kind] || ["•", b.kind];
    const deps = b.others ? h("span", { class: "deps" }, ` + ${plural(b.others, "dependency", "dependencies")}`) : null;
    return h("div", { class: `entry ${b.kind}` },
      h("div", { class: "verb" }, h("span", { class: "icon" }, icon), verb, deps),
      h("div", { class: "chips" }, b.names.map((n) => chip(n, b.kind, side))),
      b.command ? h("div", { class: "cmd" }, `$ ${b.command}`) : null);
  });
}

function dayKey(at) {
  const d = new Date(at);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

function dayLabel(key) {
  const [y, m, d] = key.split("-").map(Number);
  const date = new Date(y, m - 1, d);
  const opts = { weekday: "short", month: "short", day: "numeric" };
  if (y !== new Date().getFullYear()) opts.year = "numeric";
  return date.toLocaleDateString(undefined, opts);
}

function stillDiffers(e) {
  return e.kind === "sync" || (e.names || []).some((n) => ["differs", "planned"].includes(n.status));
}

function diaryView(diary) {
  const syncs = diary.events.filter((e) => e.kind === "sync");
  const lastSync = syncs.length ? syncs[0].at : null;
  const D = S.diary || (S.diary = { since: lastSync ? "sync" : "all", onlyDiff: false, days: 30 });
  if (!lastSync) D.since = "all";
  const events = diary.events.filter((e) =>
    (D.since === "all" || new Date(e.at) >= new Date(lastSync)) && (!D.onlyDiff || stillDiffers(e)));
  const days = [];
  for (const e of events) {
    const k = dayKey(e.at);
    if (!days.length || days[days.length - 1].key !== k) days.push({ key: k, left: [], right: [], syncs: [] });
    const day = days[days.length - 1];
    (e.kind === "sync" ? day.syncs : day[e.side]).push(e);
  }
  const shown = days.slice(0, D.days);
  const rerender = () => renderOverview();
  const controls = h("div", { class: "diarycontrols" },
    lastSync ? h("div", { class: "seg-toggle" },
      h("button", { class: D.since === "sync" ? "on" : "", onclick: () => { D.since = "sync"; rerender(); } }, "Since last sync"),
      h("button", { class: D.since === "all" ? "on" : "", onclick: () => { D.since = "all"; rerender(); } }, "Everything")) : null,
    h("label", {}, h("input", { type: "checkbox", checked: D.onlyDiff, onchange: (e) => { D.onlyDiff = e.target.checked; rerender(); } }),
      "Only what still differs"));
  const lanesHead = h("div", { class: "lanes head" },
    h("div", { class: "lane left" }, h("span", { class: "machine left" }, h("span", { class: "dot left" }), L())),
    h("div", { class: "spine" }),
    h("div", { class: "lane right" }, h("span", { class: "machine right" }, h("span", { class: "dot right" }), R())));
  const rows = [];
  for (const day of shown) {
    rows.push(h("div", { class: "lanes" },
      h("div", { class: "lane left" }, laneBlocks(day.left, "left")),
      h("div", { class: "spine" }, h("span", { class: "date" }, dayLabel(day.key))),
      h("div", { class: "lane right" }, laneBlocks(day.right, "right"))));
    for (const sync of day.syncs) {
      const ok = sync.ops.filter((o) => o.ok).length;
      rows.push(h("div", { class: "syncrow" }, h("span", { class: "logo" }, "≈"),
        h("div", {}, h("b", {}, `Synced with Sameish: ${plural(ok, "change")}`),
          h("div", { class: "syncops" }, sync.ops.map((o) => h("span", { class: o.ok ? "" : "bad" },
            o.side ? h("span", { class: `dot ${o.side}` }) : null, ` ${o.summary}${o.side ? ` on ${sideName(o.side)}` : ""}${o.ok ? "" : " (failed)"}`))))));
    }
  }
  if (!rows.length) rows.push(h("div", { class: "empty" }, D.onlyDiff ? "Nothing here still differs." : "Nothing happened in this period."));
  const begins = ["left", "right"].map((side) => diary.begins[side] ?
    `${sideName(side)}'s package history begins ${dayLabel(dayKey(diary.begins[side]))}` : null).filter(Boolean);
  return h("div", { class: "diary" },
    h("div", { class: "diaryhead" }, h("div", {}, h("h2", {}, "What happened"),
      h("p", { class: "sub" }, "Read from each machine's package history and file times. Nothing had to be installed or running beforehand.")),
      controls),
    lanesHead, rows,
    days.length > shown.length ? h("div", { class: "more" }, h("button", { onclick: () => { D.days += 30; rerender(); } },
      `Show older (${plural(days.length - shown.length, "more day")})`)) : null,
    h("ul", { class: "evidence diarynotes" }, [...begins, ...diary.notes].map((n) => h("li", {}, n))));
}

function renderOverview() {
  if (S.mode !== "overview" || !S.overview) return;
  $("overview").replaceChildren(meterHero(S.overview.meter), diaryView(S.overview.diary));
}

// ---------- boot ----------
$("search").addEventListener("input", (e) => { S.search = e.target.value; renderList(); });
$("planbtn").addEventListener("click", openPlan);
$("brand").addEventListener("click", openOverview);
$("modal").addEventListener("click", (e) => { if (e.target.id === "modal") e.target.hidden = true; });
$("refresh").addEventListener("click", async () => {
  const b = $("refresh");
  b.disabled = true; b.textContent = "Inspecting…";
  try { S.session = await api("/api/refresh", {}); S.details.clear(); render(); toast("Both machines inspected again"); }
  catch (e) { toast(e.message, true); }
  finally { b.disabled = false; b.textContent = "Refresh"; }
});

(async () => {
  try {
    await reload(); setMode("review"); render(); renderDetail(null);
    const hash = new URLSearchParams(location.hash.slice(1));
    if (hash.has("plan")) openPlan();
    else if (hash.get("item")) { S.view = "any"; render(); select(hash.get("item"), true); }
    else if (AREAS.some(([a]) => a === hash.get("area"))) { S.area = hash.get("area"); render(); renderDetail(null); }
    else if (hash.has("diary")) { await openOverview(); document.querySelector(".diary")?.scrollIntoView(); }
    else if (!hash.has("review")) openOverview();  // the overview is the landing page
  }
  catch (e) { $("detail").replaceChildren(h("div", { class: "errors" }, e.message)); }
})();
