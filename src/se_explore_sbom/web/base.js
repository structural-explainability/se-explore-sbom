const $ = (s, r = document) => r.querySelector(s);
const NS = 'http://www.w3.org/2000/svg';
const DATA = JSON.parse($('#data').textContent);
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) k.startsWith('on') ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v);
  e.append(...kids); return e;
}
function sv(tag, attrs = {}, ...kids) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) k.startsWith('on') ? e.addEventListener(k.slice(2), v) : e.setAttribute(k, v);
  e.append(...kids); return e;
}
const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const fmt = n => Number(n).toLocaleString('en-US');
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
function seg(host, options, get, set) {
  const box = el('div', { class: 'seg', role: 'group' });
  const paint = () => [...box.children].forEach((b, i) => b.setAttribute('aria-pressed', String(options[i][0] === get())));
  for (const [value, text] of options) box.append(el('button', { type: 'button', onclick: () => { set(value); paint(); } }, text));
  host.replaceChildren(box); paint(); return paint;
}
const tip = document.body.appendChild(el('div', { class: 'tip', role: 'status' }));
function showTip(ev, ...content) {
  tip.replaceChildren(...content); tip.style.display = 'block';
  const r = tip.getBoundingClientRect();
  tip.style.left = Math.max(6, Math.min(ev.clientX + 14, innerWidth - r.width - 8)) + 'px';
  tip.style.top = (ev.clientY + r.height + 22 > innerHeight ? ev.clientY - r.height - 12 : ev.clientY + 16) + 'px';
}
const hideTip = () => { tip.style.display = 'none'; };
const line = (...t) => el('div', {}, ...t);
/* Reads state from the address, so a view can be linked and captured. */
const query = new URLSearchParams(location.hash.slice(1));
if (query.get('theme')) document.documentElement.dataset.theme = query.get('theme');
{
  const here = location.pathname.split('/').pop() || 'index.html';
  $('nav').append(...[['index', 'Overview'], ['copies', 'Which copy is which?'], ['shape', 'Known by its connections'],
    ['field', 'What the evidence settles'], ['worlds', 'Every way it could have gone']].map(([f, t]) => {
    const a = el('a', { href: f + '.html' }, t);
    if (here === f + '.html') a.setAttribute('aria-current', 'page');
    return a;
  }));
}
