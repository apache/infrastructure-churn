/* Applies the saved light/dark choice before first paint (the CSP forbids inline scripts). */
(function () {
  try {
    var t = localStorage.getItem('churn-theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (e) { /* storage disabled */ }
})();
