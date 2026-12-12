/* Animated topographic contour background (Steep warm-paper palette) */
(() => {
  const canvas = document.getElementById('topoCanvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;

  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  let width = 0;
  let height = 0;
  let dpr = 1;
  let time = 0;
  const pointer = { x: -9999, y: -9999, tx: -9999, ty: -9999, active: false };

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function elevation(x, y, t) {
    const nx = x * 0.0028;
    const ny = y * 0.0028;
    let v =
      Math.sin(nx * 1.7 + t * 0.35) * Math.cos(ny * 1.4 - t * 0.25) * 0.55 +
      Math.sin((nx + ny) * 2.1 - t * 0.22) * 0.3 +
      Math.cos(nx * 3.1 - ny * 2.4 + t * 0.18) * 0.15;

    if (pointer.active) {
      const dx = x - pointer.x;
      const dy = y - pointer.y;
      const distSq = dx * dx + dy * dy;
      const radiusSq = 220 * 220;
      if (distSq < radiusSq) {
        const falloff = 1 - distSq / radiusSq;
        v += falloff * falloff * 0.65;
      }
    }
    return v;
  }

  function draw() {
    ctx.clearRect(0, 0, width, height);

    // Subtle warm paper atmospheric glow behind contours
    const grad = ctx.createRadialGradient(
      width * 0.16,
      height * 0.14,
      0,
      width * 0.16,
      height * 0.14,
      Math.max(width, height) * 0.55
    );
    grad.addColorStop(0, 'rgba(251, 225, 209, 0.52)');
    grad.addColorStop(1, 'rgba(255, 255, 255, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, width, height);

    const step = 28;
    const cols = Math.ceil(width / step) + 1;
    const rows = Math.ceil(height / step) + 1;
    const grid = new Float32Array(cols * rows);

    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        grid[r * cols + c] = elevation(c * step, r * step, time);
      }
    }

    const levels = [-0.55, -0.35, -0.15, 0.05, 0.25, 0.45, 0.65];
    ctx.lineWidth = 1;

    for (let li = 0; li < levels.length; li++) {
      const iso = levels[li];
      ctx.strokeStyle =
        li % 3 === 0 ? 'rgba(93, 42, 26, 0.11)' : 'rgba(23, 25, 28, 0.075)';
      ctx.beginPath();

      for (let r = 0; r < rows - 1; r++) {
        for (let c = 0; c < cols - 1; c++) {
          const i0 = r * cols + c;
          const v0 = grid[i0];
          const v1 = grid[i0 + 1];
          const v2 = grid[i0 + cols + 1];
          const v3 = grid[i0 + cols];

          const pts = [];
          const x = c * step;
          const y = r * step;

          if ((v0 < iso) !== (v1 < iso)) {
            const t = (iso - v0) / (v1 - v0 || 1e-6);
            pts.push([x + t * step, y]);
          }
          if ((v1 < iso) !== (v2 < iso)) {
            const t = (iso - v1) / (v2 - v1 || 1e-6);
            pts.push([x + step, y + t * step]);
          }
          if ((v2 < iso) !== (v3 < iso)) {
            const t = (iso - v2) / (v3 - v2 || 1e-6);
            pts.push([x + (1 - t) * step, y + step]);
          }
          if ((v3 < iso) !== (v0 < iso)) {
            const t = (iso - v3) / (v0 - v3 || 1e-6);
            pts.push([x, y + (1 - t) * step]);
          }

          if (pts.length >= 2) {
            ctx.moveTo(pts[0][0], pts[0][1]);
            ctx.lineTo(pts[1][0], pts[1][1]);
          }
        }
      }
      ctx.stroke();
    }
  }

  function tick() {
    pointer.x += (pointer.tx - pointer.x) * 0.12;
    pointer.y += (pointer.ty - pointer.y) * 0.12;
    time += 0.012;
    draw();
    if (!reducedMotion) {
      requestAnimationFrame(tick);
    }
  }

  window.addEventListener('resize', () => {
    resize();
    if (reducedMotion) draw();
  });

  window.addEventListener(
    'mousemove',
    (e) => {
      pointer.tx = e.clientX;
      pointer.ty = e.clientY;
      pointer.active = true;
    },
    { passive: true }
  );

  window.addEventListener('mouseleave', () => {
    pointer.active = false;
  });

  resize();
  if (reducedMotion) {
    draw();
  } else {
    requestAnimationFrame(tick);
  }
})();
