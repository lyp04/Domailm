// Copy buttons and confirmation prompts; everything else works without JavaScript.
document.addEventListener('click', function (e) {
  var btn = e.target.closest('[data-copy],[data-copy-text]');
  if (btn) {
    var text = btn.dataset.copyText;
    if (text === undefined) {
      var el = document.getElementById(btn.dataset.copy);
      text = el ? el.textContent : '';
    }
    navigator.clipboard.writeText(text).then(function () {
      var old = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(function () { btn.textContent = old; }, 1500);
    });
    return;
  }
  var c = e.target.closest('button[data-confirm]');
  if (c && !confirm(c.dataset.confirm)) e.preventDefault();
});
document.addEventListener('submit', function (e) {
  var msg = e.target.dataset.confirm;
  if (msg && !confirm(msg)) e.preventDefault();
});
