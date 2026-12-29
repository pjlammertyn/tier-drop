// Responsive navigation bar (native popover when collapsed, inline when wide)
const header = document.querySelector('.site-header');
const inner = document.querySelector('.header-inner');
const menu = document.getElementById('site-menu');

let lastMeasuredWidth = 0;

function updateNavLayout(forceMeasure = false) {
  if (!header || !inner || !menu) return;

  const currentWidth = header.getBoundingClientRect().width;
  const isWide = header.classList.contains('is-wide');
  if (!forceMeasure && !isWide && currentWidth <= lastMeasuredWidth) {
    return;
  }
  lastMeasuredWidth = currentWidth;

  const wasOpen = menu.hasAttribute('popover') && menu.matches(':popover-open');
  header.classList.add('is-measuring');
  menu.removeAttribute('popover');
  header.classList.add('is-wide');

  const fits = inner.scrollWidth <= inner.clientWidth;
  if (!fits) {
    header.classList.remove('is-wide');
    menu.setAttribute('popover', 'auto');
    if (wasOpen && typeof menu.showPopover === 'function') {
      menu.showPopover();
    }
  }

  requestAnimationFrame(() => {
    header.classList.remove('is-measuring');
  });
}

if (header && inner && menu) {
  if ('ResizeObserver' in window) {
    const ro = new ResizeObserver(() => updateNavLayout(false));
    ro.observe(header);
    ro.observe(menu);
  } else {
    window.addEventListener('resize', () => updateNavLayout(true));
  }
  updateNavLayout(true);

  menu.addEventListener('click', (event) => {
    if (event.target.closest('a[href^="#"]') && menu.hasAttribute('popover') && typeof menu.hidePopover === 'function') {
      menu.hidePopover();
    }
  });
}

// Accessible copy buttons using Invoker Commands with click fallback
const timers = new WeakMap();
let lastMessage = '';

function report(button, ok) {
  const tip = button.nextElementSibling;
  clearTimeout(timers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');

  let message = ok ? 'Copied' : 'Copy failed';
  if (message === lastMessage) message += '\u00A0';
  lastMessage = message;

  if (tip) tip.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  if (tip) {
    requestAnimationFrame(() => {
      tip.textContent = message;
    });
  }

  timers.set(
    button,
    setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      if (tip) tip.textContent = '';
    }, 2000)
  );
}

async function copy(button, target) {
  const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    report(button, true);
  } catch {
    report(button, false);
  }
}

document.addEventListener(
  'command',
  (event) => {
    if (event.command === '--copy') {
      copy(event.source, event.target);
    }
  },
  true
);

if (!('CommandEvent' in window)) {
  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;
    const button = event.target.closest('button[command="--copy"]');
    if (!button) return;
    const target = document.getElementById(button.getAttribute('commandfor'));
    if (target) copy(button, target);
  });
}
