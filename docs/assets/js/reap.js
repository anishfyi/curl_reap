// The first message of a secure connection, field by field: the captured browser, curl_reap posing as it, and Python's ssl module.
const data = JSON.parse(document.getElementById('hello').textContent);
const names = {chrome: 'Chrome 150', firefox: 'Firefox 147', safari: 'Safari 26'};
const strip = (id, mine, ref, ordered) => {
  let same = 0;
  const pool = [...ref];
  document.getElementById(id).innerHTML = mine.map((c, i) => {
    let ok = ordered ? ref[i] === c : pool.includes(c);
    if (!ordered && ok) pool.splice(pool.indexOf(c), 1);
    if (ok) same++;
    return `<li${ok ? ' class="same"' : ''}>${c === 'GREASE' ? 'rnd' : c}</li>`;
  }).join('');
  return same;
};
function draw(b) {
  const t = data[b], order = c => t.fixed ? c : [...c].sort();
  document.getElementById('who').textContent = `${names[b]}, recorded`;
  for (const [k, d] of [['browser', t.captured], ['reap', t.reap], ['python', data.python]]) {
    const c = strip(`${k}-c`, d.ciphers, t.captured.ciphers, true), x = strip(`${k}-x`, order(d.extensions), order(t.captured.extensions), t.fixed);
    document.getElementById(`${k}-id`).textContent = k === 'browser' ? t.reap.ja4 : d.ja4;
    const all = c === t.captured.ciphers.length && x === t.captured.extensions.length && d.ciphers.length === c && d.extensions.length === x;
    if (k !== 'browser') document.getElementById(`${k}-say`).textContent = all ? 'Every field matches' : `${c + x} of ${t.captured.ciphers.length + t.captured.extensions.length} fields match`;
  }
  document.getElementById('order').textContent = t.fixed ? 'Both lists are compared in order.' : 'Chrome shuffles its extensions on every connection, so those are sorted first.';
}
document.querySelector('.pick').addEventListener('pick', e => draw(e.target.dataset.b));
