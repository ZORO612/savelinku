'use strict';
document.querySelectorAll('.copy-btn').forEach((button) => {
  button.addEventListener('click', async () => {
    const value = button.dataset.url;
    const url = /^https?:\/\//i.test(value) ? value : `${window.location.origin}${value.startsWith('/') ? '' : '/'}${value}`;
    try {
      await navigator.clipboard.writeText(url);
      const old = button.textContent;
      button.textContent = 'Tersalin ✓';
      setTimeout(() => { button.textContent = old; }, 1400);
    } catch {
      window.prompt('Salin tautan ini:', url);
    }
  });
});
