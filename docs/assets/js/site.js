// Shared by the tool sites: the theme switch, copy buttons and tabs. The pages read and work without it.
const root = document.documentElement;
const dark = () => root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
for (const b of document.querySelectorAll('.theme')) {
  const say = () => b.setAttribute('aria-label', dark() ? 'Use the light theme' : 'Use the dark theme');
  say();
  b.addEventListener('click', () => {
    root.dataset.theme = dark() ? 'light' : 'dark';
    try { localStorage.setItem('theme', root.dataset.theme) } catch {}
    say();
  });
}
for (const b of document.querySelectorAll('.copy')) b.addEventListener('click', async () => {
  const label = b.querySelector('span');
  try { await navigator.clipboard.writeText(b.querySelector('code').textContent); label.textContent = 'Copied' }
  catch { label.textContent = 'Press Ctrl+C'; getSelection().selectAllChildren(b.querySelector('code')) }
  setTimeout(() => { label.textContent = 'Copy' }, 1800);
});
for (const list of document.querySelectorAll('[role=tablist]')) {
  const tabs = [...list.querySelectorAll('[role=tab]')];
  const pick = (t, focus) => {
    for (const x of tabs) {
      const on = x === t;
      x.setAttribute('aria-selected', on); x.tabIndex = on ? 0 : -1;
      const id = x.getAttribute('aria-controls'), panel = tabs.some(y => y !== x && y.getAttribute('aria-controls') === id) ? null : document.getElementById(id);
      if (panel) panel.hidden = !on;
    }
    if (focus) t.focus();
    t.dispatchEvent(new CustomEvent('pick', {bubbles: true}));
  };
  list.addEventListener('click', e => { const t = e.target.closest('[role=tab]'); if (t) pick(t) });
  list.addEventListener('keydown', e => {
    const step = {ArrowRight: 1, ArrowLeft: -1, ...(list.getAttribute('aria-orientation') === 'vertical' && {ArrowDown: 1, ArrowUp: -1})}[e.key];
    if (step) { e.preventDefault(); pick(tabs[(tabs.indexOf(document.activeElement) + step + tabs.length) % tabs.length], true) }
  });
}
