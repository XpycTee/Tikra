(() => {
  const menu = document.getElementById('site-menu');
  const links = document.getElementById('site-nav-links');
  if (menu && links) {
    const setOpen = open => {
      links.classList.toggle('open', open);
      menu.setAttribute('aria-expanded', String(open));
    };
    menu.addEventListener('click', () => setOpen(!links.classList.contains('open')));
    links.querySelectorAll('a, label').forEach(item => {
      item.addEventListener('click', () => setOpen(false));
    });
    document.addEventListener('keydown', event => {
      if (event.key === 'Escape') setOpen(false);
    });
  }
  const year = document.getElementById('year');
  if (year) year.textContent = new Date().getFullYear();
})();
