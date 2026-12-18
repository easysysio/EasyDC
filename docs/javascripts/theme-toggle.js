// A light/dark switch for the landing page.
//
// The landing page draws its own navbar and hides the theme's header, and the
// theme's light/dark switch with it. Its button (.es-theme-toggle) picks the
// hidden switch's other scheme, so the theme saves the choice as usual and the
// documentation pages follow it. (Neither of the switch's inputs is marked
// checked while the header is hidden, so it goes by the page's scheme.)
(function () {
  if (window.__esThemeToggle) return;
  window.__esThemeToggle = true;

  document.addEventListener("click", function (event) {
    if (!event.target.closest(".es-theme-toggle")) return;
    var current = document.body.getAttribute("data-md-color-scheme");
    var inputs = document.querySelectorAll(
      '[data-md-component="palette"] input[name="__palette"]'
    );
    for (var i = 0; i < inputs.length; i++) {
      if (inputs[i].getAttribute("data-md-color-scheme") !== current) {
        inputs[i].click();
        return;
      }
    }
  });
})();
