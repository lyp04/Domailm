// Progressive enhancements only: copy buttons, confirmation prompts and remembering
// whether collapsible navigation groups are open. Every page works without JavaScript.
(function () {
  'use strict';

  function store(op, key, value) {
    try {
      if (op === 'get') return window.localStorage.getItem(key);
      window.localStorage.setItem(key, value);
    } catch (e) { /* private mode or storage disabled */ }
    return null;
  }

  document.addEventListener('click', function (e) {
    var btn = e.target.closest('[data-copy],[data-copy-text]');
    if (btn) {
      var text = btn.dataset.copyText;
      if (text === undefined) {
        var el = document.getElementById(btn.dataset.copy);
        text = el ? el.textContent : '';
      }
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(text).then(function () {
        if (btn.dataset.copied) return;
        var old = btn.innerHTML;
        btn.dataset.copied = '1';
        btn.textContent = document.documentElement.dataset.i18nCopied || 'Copied';
        setTimeout(function () { btn.innerHTML = old; delete btn.dataset.copied; }, 1500);
      });
      return;
    }
    var c = e.target.closest('button[data-confirm]');
    if (c && !window.confirm(c.dataset.confirm)) e.preventDefault();
  });

  document.addEventListener('submit', function (e) {
    var submitter = e.submitter;
    if (submitter && submitter.dataset.confirm) return; // already asked on click
    var msg = e.target.dataset.confirm;
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // Keep collapsible nav groups the way the user left them. A group that contains the
  // current page is always rendered open by the server and stays open.
  document.querySelectorAll('details[data-remember]').forEach(function (d) {
    var key = 'domailm:' + d.dataset.remember;
    if (!d.open && store('get', key) === 'open') d.open = true;
    d.addEventListener('toggle', function () { store('set', key, d.open ? 'open' : 'closed'); });
  });
})();
