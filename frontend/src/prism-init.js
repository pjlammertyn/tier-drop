// Prevent Prism from automatically scanning and mutating DOM elements on load
if (typeof window !== 'undefined') {
  window.Prism = window.Prism || {};
  window.Prism.manual = true;
}
