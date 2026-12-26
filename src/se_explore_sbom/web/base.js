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
/* One meaning per term, shared by the introduction's table and by every dotted term. */
const TERMS = {
  component: ['Component', 'A part', 'One of the ready-made parts a program is built from'],
  sbom: ['SBOM', 'A parts list', 'Software bill of materials: the list of components in one program'],
  record: ['Component record', 'One entry in the parts list', 'What one SBOM says about one component'],
  format: ['Format', 'The design of the form', 'CycloneDX and SPDX'],
  converter: ['Converter', 'The clerk who copies the list onto the other form', 'cdx2spdx and Syft'],
  source: ['Source SBOM', 'The original list', 'Written in CycloneDX'],
  converted: ['Converted SBOM', 'The new list', 'Written in SPDX, by cdx2spdx or by Syft'],
  purl: ['PURL', 'A catalog number', 'Package URL: names the catalog, component and version'],
  hash: ['Hash', 'A fingerprint', 'Computed from the component’s published package, the file you download. The same package always gives the same hash, wherever it is installed'],
  containment: ['Containment', 'Installed inside', 'One component is installed inside another component’s folder. The inner one is contained by the outer one'],
  dependency: ['Dependency', 'Needs', 'One component needs another one to work. Drawn as arrows'],
  counterpart: ['Counterparts', 'The same entry on both lists', 'A component record in the source SBOM and the one in the converted SBOM that came from it'],
  correspondence: ['Correspondence', 'The full pairing', 'Which source component record goes with which converted one'],
  evidence: ['Evidence', 'What supports the pairing', 'Hashes, containment links and dependency links recorded in the two SBOMs'],
  settled: ['Settled', 'Only one possibility left', 'The accepted evidence leaves exactly one possible counterpart']
};
const term = (key, text) => el('span', { class: 't', 'data-t': key }, text);
function explain(root) {
  for (const e of root.querySelectorAll('.t:not([tabindex])')) {
    const [name, like, meaning] = TERMS[e.dataset.t];
    e.tabIndex = 0; e.setAttribute('aria-label', `${e.textContent} (${name}: ${meaning})`);
    const show = () => { const r = e.getBoundingClientRect(); showTip({ clientX: r.left - 14, clientY: r.bottom - 8 }, line(el('b', {}, name), ': ' + like.toLowerCase().replace('spdx', 'SPDX')), line(meaning + '.')); };
    for (const k of ['mouseenter', 'focus', 'click']) e.addEventListener(k, show);
    for (const k of ['mouseleave', 'blur']) e.addEventListener(k, hideTip);
  }
}
addEventListener('keydown', e => { if (e.key === 'Escape') hideTip(); });
/* The strip that opens each view: what the reader is looking at. */
const PROGRAM = { program: 'Program', source: term('source', 'Source SBOM'), converter: term('converter', 'Converter'), converted: term('converted', 'Converted SBOM'), evidence: term('evidence', 'Evidence used'), marks: 'How to read the picture' };
function facts(values) {
  $('#facts').className = 'card facts';
  $('#facts').replaceChildren(el('h2', {}, 'What you are looking at'), ...Object.entries(values).map(([k, v]) =>
    el('div', k === 'evidence' || k === 'marks' ? { class: 'wide' } : {}, el('span', { class: 'k' }, typeof PROGRAM[k] === 'string' ? PROGRAM[k] : PROGRAM[k].cloneNode(true)), ...[v].flat())));
  explain($('#facts'));
}
/* Reads state from the address, so a view can be linked and captured. */
const query = new URLSearchParams(location.hash.slice(1));
if (query.get('theme')) document.documentElement.dataset.theme = query.get('theme');
/* fig=<id> shows one card with its strip, for tools/figures.py. bare drops the strip. */
if (query.get('fig')) { document.body.classList.add('fig', ...(query.get('bare') ? ['bare'] : [])); $('#' + query.get('fig')).classList.add('figure'); }
{
  const here = location.pathname.split('/').pop() || 'index.html';
  $('nav').append(...[['index', 'Overview'], ['engineers', 'SBOMs for Engineers'], ['copies', 'Which copy is which?'], ['shape', 'Known by its connections'],
    ['field', 'What the evidence settles'], ['worlds', 'Every way it could have gone']].map(([f, t]) => {
    const a = el('a', { href: f + '.html' }, t);
    if (here === f + '.html') a.setAttribute('aria-current', 'page');
    return a;
  }));
}
/* The same footer on every page. The mark is GitHub's, drawn inline so pages load nothing. */
{
  const mark = sv('svg', { viewBox: '0 0 16 16', width: 18, height: 18, 'aria-hidden': 'true' }, sv('path', { fill: 'currentColor', d: 'M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z' }));
  const org = 'https://github.com/structural-explainability';
  document.body.append(el('footer', {}, el('a', { href: org + '/se-explore-sbom' }, mark, 'se-explore-sbom on GitHub'),
    el('a', { href: org }, 'Structural Explainability'), el('a', { href: 'https://chain-sec.github.io/' }, 'ChainSEC 2027')));
}
explain(document);
