const menu = document.getElementById('menu');
const navLinks = document.getElementById('navLinks');
menu.addEventListener('click', () => {
  const open = navLinks.classList.toggle('open');
  menu.setAttribute('aria-expanded', String(open));
});
navLinks.querySelectorAll('a').forEach(link => link.addEventListener('click', () => {
  navLinks.classList.remove('open');
  menu.setAttribute('aria-expanded', 'false');
}));
const year = document.getElementById('year');
if (year) year.textContent = new Date().getFullYear();
const tabs = Array.from(document.querySelectorAll('.code-tab'));
const panels = Array.from(document.querySelectorAll('.tab-panel'));
function activateTab(tab) {
  tabs.forEach(t => {
    const active = t === tab;
    t.classList.toggle('is-active', active);
    t.setAttribute('aria-selected', String(active));
    t.tabIndex = active ? 0 : -1;
  });
  panels.forEach(panel => {
    panel.classList.toggle('is-active', panel.id === `panel-${tab.dataset.tab}`);
  });
}
tabs.forEach((tab, index) => {
  tab.addEventListener('click', () => activateTab(tab));
  tab.addEventListener('keydown', event => {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
    event.preventDefault();
    const next = tabs[(index + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
    activateTab(next);
    next.focus();
  });
});
const copy = document.getElementById('copy');
if (copy) {
  copy.addEventListener('click', async () => {
    const activePanel = document.querySelector('.tab-panel.is-active');
    const pre = activePanel ? activePanel.querySelector('pre') : null;
    const clone = pre ? pre.cloneNode(true) : null;
    if (clone) clone.querySelectorAll('.term-prompt').forEach(prompt => prompt.remove());
    const text = clone ? clone.textContent : '';
    try {
      await navigator.clipboard.writeText(text);
      copy.textContent = 'Copied!';
      setTimeout(() => copy.textContent = 'Copy', 1600);
    } catch {
      copy.textContent = 'Select text';
    }
  });
}
