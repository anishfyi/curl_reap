// The first message of a secure connection: the recorded browser, curl_reap posing as it, and Python's ssl module.
import { plan, rosette } from './rosette.js';
const el = id => document.getElementById(id), data = JSON.parse(el('hello').textContent), sheet = JSON.parse(el('sheet').textContent);
const names = { chrome: 'Chrome 150', firefox: 'Firefox 147', safari: 'Safari 26' }, still = matchMedia('(prefers-reduced-motion: reduce)');
let who = 'chrome';
const tint = c => { const s = getComputedStyle(c); return { ink: s.getPropertyValue('--line-a'), ink2: s.getPropertyValue('--line-b') } };
function seal(c, parts, w = 1, extra = {}) {
  const d = Math.min(3, devicePixelRatio || 1), s = c.clientWidth; if (!s) return;
  const px = Math.round(s * d); if (c.width !== px) c.width = c.height = px;
  const g = c.getContext('2d'); g.setTransform(d, 0, 0, d, 0, 0); g.clearRect(0, 0, s, s);
  rosette(g, s / 2, s / 2, s / 2 - 2, parts, { ...tint(c), w, steps: Math.max(420, Math.min(1500, s * 1.6)), ...extra });
}
const big = el('seal'), bigPlan = plan(data.chrome.captured.ciphers, data.chrome.captured.extensions);
let done = still.matches ? 1 : 0;
const hero = () => seal(big, bigPlan, Math.max(.8, big.clientWidth / 860), { done });
const strip = (id, mine, ref, ordered) => {
  let same = 0; const pool = [...ref];
  el(id).innerHTML = mine.map((c, i) => { const ok = ordered ? ref[i] === c : pool.includes(c); if (!ordered && ok) pool.splice(pool.indexOf(c), 1); if (ok) same++; return `<li${ok ? ' class="same"' : ''}>${c === 'GREASE' ? 'rnd' : c}</li>` }).join('');
  return same;
};
const three = () => { const t = data[who]; for (const [k, d] of [['browser', t.captured], ['reap', t.reap], ['python', data.python]]) seal(el(`${k}-r`), plan(d.ciphers, d.extensions), .95) };
function compare() {
  const t = data[who], order = c => t.fixed ? c : [...c].sort();
  el('who').textContent = `${names[who]}, recorded`;
  for (const [k, d] of [['browser', t.captured], ['reap', t.reap], ['python', data.python]]) {
    const c = strip(`${k}-c`, d.ciphers, t.captured.ciphers, true), x = strip(`${k}-x`, order(d.extensions), order(t.captured.extensions), t.fixed);
    el(`${k}-id`).textContent = k === 'browser' ? t.reap.ja4 : d.ja4;
    const n = t.captured.ciphers.length + t.captured.extensions.length, all = c + x === n && d.ciphers.length + d.extensions.length === n;
    if (k !== 'browser') el(`${k}-say`).textContent = all ? 'Every field matches' : `${c + x} of ${n} fields match`;
  }
  el('order').textContent = t.fixed ? 'Both lists are compared in order.' : 'Chrome shuffles its extensions on every connection, so those are sorted first.';
  three();
}
document.querySelector('.pick').addEventListener('pick', e => { who = e.target.dataset.b; compare() });
const wall = [...document.querySelectorAll('.wall canvas')];
const draw = c => seal(c, plan(...sheet[c.dataset.i]), Math.max(.74, c.clientWidth / 520));
const seen = new Set(), see = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { see.unobserve(e.target); seen.add(e.target); draw(e.target) } }), { rootMargin: '400px' });
wall.forEach(c => see.observe(c));
compare(); hero();
if (done < 1) { const t0 = performance.now(); (function tick(t) { const p = Math.min(1, Math.max(0, t - t0) / 2000); done = p < .5 ? 2 * p * p : 1 - Math.pow(-2 * p + 2, 2) / 2; hero(); if (p < 1) requestAnimationFrame(tick); else { done = 1; hero() } })(t0) }
const again = () => { if (done === 1) hero(); three(); seen.forEach(draw) };
let w = innerWidth; addEventListener('resize', () => { if (innerWidth !== w) { w = innerWidth; again() } });
new MutationObserver(again).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] }); matchMedia('(prefers-color-scheme: dark)').addEventListener('change', again);
