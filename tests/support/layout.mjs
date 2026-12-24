// Runs inside the page: what a person looking at this screen would call broken.
// Returns a list of findings, empty when nothing overflows, overlaps, is cut off, unreadable or untranslated.
export function inspect(lang, ownText = "") {
  for (const moving of document.getAnimations()) if (Number.isFinite(moving.effect.getComputedTiming().endTime)) moving.finish();
  const found = new Set();
  const name = el => `<${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : el.className && typeof el.className === "string" ? `.${el.className.trim().split(/\s+/).join(".")}` : ""}>`;
  const shown = el => el.checkVisibility({ visibilityProperty: true, opacityProperty: true });
  const top = [...document.querySelectorAll(".modal-overlay.active")].filter(shown).sort((a, b) => getComputedStyle(a).zIndex - getComputedStyle(b).zIndex).pop();
  const drawer = document.querySelector(".sidebar-pane.drawer-open") || [...document.querySelectorAll(".item-edit-drawer")].find(shown);
  const detail = innerWidth <= 840 && document.querySelector(".detail-view-pane.mobile-open");
  const scope = top || drawer || detail || document.body;

  const clips = el => {
    const box = { left: 0, top: 0, right: innerWidth, bottom: innerHeight };
    for (let up = el; up && up !== document.body; up = up.parentElement) {
      const style = getComputedStyle(up);
      if (style.overflowX === "visible" && style.overflowY === "visible") continue;
      const r = up.getBoundingClientRect();
      if (style.overflowX !== "visible") { box.left = Math.max(box.left, r.left); box.right = Math.min(box.right, r.right); }
      if (style.overflowY !== "visible") { box.top = Math.max(box.top, r.top); box.bottom = Math.min(box.bottom, r.bottom); }
    }
    return box;
  };

  if (document.scrollingElement.scrollWidth > innerWidth) found.add(`the page is ${document.scrollingElement.scrollWidth}px wide in a ${innerWidth}px window`);
  const elements = [scope, ...scope.querySelectorAll("*")].filter(shown);
  for (const el of elements) {
    const style = getComputedStyle(el), r = el.getBoundingClientRect();
    if (!r.width || !r.height || el.closest("svg")) continue;
    const scrolls = /auto|scroll/.test(style.overflowX);
    if (el.scrollWidth > el.clientWidth + 1 && el.clientWidth && style.display !== "inline" && style.textOverflow !== "ellipsis" && (scrolls || style.overflowX === "hidden" || el.matches("button, label"))) {
      found.add(`${name(el)} is cut off sideways: ${el.scrollWidth}px in ${el.clientWidth}px`);
    }
    const parent = clips(el.parentElement || el);
    if (r.left < parent.left - 1 || r.right > parent.right + 1) found.add(`${name(el)} sticks out sideways`);
  }

  // Controls: reachable by a click, and named
  for (const el of elements.filter(e => e.matches("button, a[href], input:not([type=hidden]), select, textarea, [tabindex='0'], summary") && !e.closest("[inert]"))) {
    el.scrollIntoView({ block: "nearest" });
    const r = el.getBoundingClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2;
    const hit = document.elementFromPoint(x, y);
    if (!hit || !(el.contains(hit) || hit.contains(el) && (hit.tagName === "LABEL" || el.type === "checkbox"))) found.add(`${name(el)} is covered by ${hit ? name(hit) : "nothing"}`);
    const label = el.getAttribute("aria-label") || el.innerText?.trim() || [...(el.labels || [])].map(l => l.innerText.trim()).join(" ") || el.title;
    if (!label && el.getAttribute("aria-hidden") !== "true") found.add(`${name(el)} has no name`);
  }
  for (const box of [scope, ...scope.querySelectorAll("*")]) if (box.scrollTop) box.scrollTop = 0;

  // A short message floats over the list for a few seconds. It may not hide the phone's navigation.
  const toast = document.getElementById("toastMsg"), nav = document.querySelector(".app-bottom-nav");
  if (toast && nav && shown(toast) && shown(nav) && toast.getBoundingClientRect().bottom > nav.getBoundingClientRect().top) found.add("the message covers the navigation");

  // Text: readable, translated, and not on top of other text
  const colour = text => { const n = text.match(/[\d.]+/g).map(Number); return [n[0], n[1], n[2], n[3] ?? 1]; };
  const over = (a, b) => [0, 1, 2].map(i => a[i] * a[3] + b[i] * (1 - a[3])).concat(1);
  const light = c => { const [r, g, b] = c.slice(0, 3).map(v => (v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  const behind = el => {
    const layers = [];
    for (let up = el; up; up = up.parentElement) {
      const c = colour(getComputedStyle(up).backgroundColor);
      if (c[3]) layers.push(c);
      if (c[3] === 1) break;
    }
    return layers.reverse().reduce((under, c) => over(c, under), [255, 255, 255, 1]);
  };
  const pieces = [];
  const walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const el = node.parentElement, text = node.textContent.trim();
    if (!text || !shown(el) || el.closest("option, script, style, svg, #toastMsg, #genModalResult, .toast")) continue;
    if (/^[a-z]+(_[a-z0-9]+)+$/.test(text) || /undefined|\[object|NaN|\{\w+\}/.test(text)) found.add(`raw text on screen: "${text}"`);
    if (lang === "th" && !ownText.includes(text) && /[a-z]{2,} [a-z]{2,} [a-z]{2,}/i.test(text) && !/[\u0e00-\u0e7f]/.test(text)) found.add(`not translated: "${text}"`);
    const style = getComputedStyle(el), under = behind(el), ink = over(colour(style.color), under);
    const [a, b] = [light(ink), light(under)].sort((x, y) => y - x), ratio = (a + 0.05) / (b + 0.05);
    const size = parseFloat(style.fontSize), large = size >= 24 || (size >= 18.66 && style.fontWeight >= 700);
    if (ratio < (large ? 3 : 4.5) && !el.closest(":disabled")) found.add(`${name(el)} "${text.slice(0, 30)}" has contrast ${ratio.toFixed(1)}`);
    if (size < 12) found.add(`${name(el)} "${text.slice(0, 30)}" is ${size}px`);
    const range = document.createRange();
    range.selectNodeContents(node);
    const edge = clips(el);
    for (const r of range.getClientRects()) {
      const box = { left: Math.max(r.left, edge.left), right: Math.min(r.right, edge.right), top: Math.max(r.top, edge.top), bottom: Math.min(r.bottom, edge.bottom) };
      if (box.right - box.left > 1 && box.bottom - box.top > 1) pieces.push({ el, text, box });
    }
  }
  for (const [i, a] of pieces.entries()) {
    for (const b of pieces.slice(i + 1)) {
      if (a.el === b.el) continue;
      const wide = Math.min(a.box.right, b.box.right) - Math.max(a.box.left, b.box.left), high = Math.min(a.box.bottom, b.box.bottom) - Math.max(a.box.top, b.box.top);
      if (wide > 2 && high > 4) found.add(`"${a.text.slice(0, 30)}" and "${b.text.slice(0, 30)}" overlap`);
    }
  }
  return [...found];
}
