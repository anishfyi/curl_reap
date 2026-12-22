// A rosette drawn from the first message of a connection, the way banknotes are engraved.
// One line for each field. The whole list sets the symmetry, so the same message always gives the same drawing.
const TAU = Math.PI * 2;
const val = id => id === 'GREASE' ? 0x0a0a : parseInt(id, 16);
const hash = (list, seed) => { let h = seed; for (const x of list) { h = Math.imul(h ^ val(x), 2654435761); h ^= h >>> 13 } h = Math.imul(h ^ h >>> 16, 2246822519); return (h ^ h >>> 14) >>> 0 };
const pick = (h, shift, n) => (h >>> shift) % n;
export function plan(ciphers, extensions) {
  const ex = [...extensions].sort(), a = hash(ciphers, 17), b = hash(ex, 91), m = 7 + pick(a, 2, 9), k = 6 + pick(b, 3, 9);
  return [
    { ink: 0, lines: ciphers.length, m, L: m * (2 + pick(a, 7, 2)), mid: .745, amp: .14, sway: .04 + pick(a, 9, 5) * .011, pinch: .35 + pick(a, 13, 4) * .12, turn: pick(a, 17, 64) / 64 * TAU },
    { ink: 1, lines: ex.length, m: k, L: k * (1 + pick(b, 7, 3)), mid: .42, amp: .14, sway: .03 + pick(b, 9, 5) * .011, pinch: .3 + pick(b, 13, 4) * .13, turn: pick(b, 17, 64) / 64 * TAU },
    { ink: 0, lines: 6, m: k, L: k * 2, mid: .165, amp: .07, sway: .018, pinch: .5, turn: 0 },
    { ink: 0, lines: 5, m, L: m * 12, mid: .962, amp: .022, sway: 0, pinch: 0, turn: 0 },
  ];
}
export function rosette(g, cx, cy, R, parts, o) {
  const n = o.steps || 900, done = o.done ?? 1;
  g.save(); g.translate(cx, cy); g.lineJoin = 'round'; g.lineWidth = o.w || 1; g.globalAlpha = o.alpha ?? .85;
  if (o.rim !== false) { g.strokeStyle = o.ink; for (const r of [.932, .992]) { g.beginPath(); g.arc(0, 0, R * r, -TAU / 4, -TAU / 4 + TAU * done); g.stroke() } }
  parts.forEach((b, j) => {
    g.strokeStyle = b.ink ? o.ink2 : o.ink;
    for (let k = 0; k < b.lines; k++) {
      // Each line is engraved in turn; a line half done is drawn half way round.
      const f = Math.max(0, Math.min(1, done * (b.lines + 6) / 1 - k)) * (done < 1 ? Math.min(1, done * 1.6) : 1), end = Math.round(n * f), ph = k / b.lines * TAU; if (!end) continue;
      g.beginPath();
      for (let i = 0; i <= end; i++) {
        const th = i / n * TAU, c = Math.cos(b.m * th), r = R * (b.mid + b.sway * c + b.amp * (1 - b.pinch * (.5 - .5 * c)) * Math.sin(b.L * th + ph)), t = th + b.turn;
        g[i ? 'lineTo' : 'moveTo'](Math.cos(t) * r, Math.sin(t) * r);
      }
      g.stroke();
    }
  });
  g.restore();
}
