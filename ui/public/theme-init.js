(function () {
  try {
    var t = localStorage.getItem('scoutline.theme');
    if (t === 'light' || t === 'dark') {
      document.documentElement.dataset.theme = t;
    }
  } catch (e) {
    // Storage may be unavailable in restricted browser contexts.
  }
})();
