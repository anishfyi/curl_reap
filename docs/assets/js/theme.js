// Loaded before the page draws, so a saved theme never flashes.
try {
  const saved = localStorage.getItem('theme');
  if (saved) document.documentElement.dataset.theme = saved;
} catch { /* storage is off */ }
