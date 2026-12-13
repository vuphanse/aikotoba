// Clickjacking guard for our frames inside web pages. A page could try to make our
// iframe invisible (opacity, overlays) and trick the user into clicking a login.
// IntersectionObserver v2 (trackVisibility) tells us whether this frame is really
// visible and unobscured; we accept clicks only after it has been visible for a moment.
(function (root) {
  'use strict';
  const ARM_MS = 400;
  let visibleSince = 0;
  let checked = false;

  try {
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          checked = true;
          const visible = typeof e.isVisible === 'boolean' ? e.isVisible : e.isIntersecting;
          if (!visible) visibleSince = 0;
          else if (!visibleSince) visibleSince = performance.now();
        }
      },
      { trackVisibility: true, delay: 100, threshold: [0] },
    );
    io.observe(document.body);
  } catch {
    // No IntersectionObserver at all: fall back to the arming delay only.
    checked = true;
    visibleSince = performance.now();
  }

  /** True when a click on this frame may act. */
  function canAct() {
    return checked && visibleSince > 0 && performance.now() - visibleSince >= ARM_MS;
  }

  root.aikotobaClickGuard = { canAct };
})(globalThis);
