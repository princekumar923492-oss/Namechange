// XNF77 FOLLOW â€” FX layer: glass orbs, particles, cursor glow, tilt, ripple, scroll progress
(function () {
  'use strict';
  var reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* ---------- floating glass orbs behind everything ---------- */
  var compact = window.matchMedia('(max-width: 700px)').matches;
  if (!compact && !reduceMotion) {
    var orbWrap = document.createElement('div');
    orbWrap.className = 'orbs';
    orbWrap.setAttribute('aria-hidden', 'true');
    var orbColors = ['orb-a', 'orb-b', 'orb-c', 'orb-d', 'orb-e'];
    orbColors.forEach(function (c) {
      var o = document.createElement('span');
      o.className = 'orb ' + c;
      orbWrap.appendChild(o);
    });
    document.body.prepend(orbWrap);
  }

  /* ---------- particle canvas ---------- */
  if (!reduceMotion) {
    var canvas = document.createElement('canvas');
    canvas.className = 'particles';
    canvas.setAttribute('aria-hidden', 'true');
    document.body.prepend(canvas);
    var ctx = canvas.getContext('2d');
    var W = 0, H = 0, pts = [];
    var COLORS = ['217,179,108', '45,212,191', '240,230,200', '236,210,157'];
    function resize() {
      W = canvas.width = window.innerWidth;
      H = canvas.height = window.innerHeight;
    }
    resize();
    window.addEventListener('resize', resize);
    var COUNT = Math.min(16, Math.floor(window.innerWidth / 60)); // halka rakho - smooth feel
    for (var i = 0; i < COUNT; i++) {
      pts.push({
        x: Math.random() * window.innerWidth,
        y: Math.random() * window.innerHeight,
        r: Math.random() * 2.2 + 0.6,
        vy: -(Math.random() * 0.55 + 0.15),
        vx: (Math.random() - 0.5) * 0.3,
        c: COLORS[i % COLORS.length],
        ph: Math.random() * Math.PI * 2,
        sp: Math.random() * 0.02 + 0.005
      });
    }
    var lastDraw = 0;
    (function draw(ts) {
      requestAnimationFrame(draw);
      if (document.hidden) return; // tab hidden hai toh canvas band â€” battery/CPU bachega
      if (ts - lastDraw < 40) return; // ~25fps kaafi hai particles ke liye
      lastDraw = ts;
      ctx.clearRect(0, 0, W, H);
      for (var j = 0; j < pts.length; j++) {
        var p = pts[j];
        p.y += p.vy * 2; p.x += p.vx + Math.sin(p.ph) * 0.15; p.ph += p.sp;
        if (p.y < -6) { p.y = H + 6; p.x = Math.random() * W; }
        if (p.x < -6) p.x = W + 6;
        if (p.x > W + 6) p.x = -6;
        var a = 0.35 + Math.abs(Math.sin(p.ph)) * 0.55;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(' + p.c + ',' + a + ')'; // shadowBlur hata diya (sabse heavy tha)
        ctx.fill();
      }
    })(0);
  }

  /* ---------- cursor glow (desktop, cheap: no rAF loop) ---------- */
  if (window.matchMedia('(pointer:fine)').matches && !reduceMotion) {
    var glow = document.createElement('div');
    glow.className = 'cursor-glow';
    glow.setAttribute('aria-hidden', 'true');
    document.body.appendChild(glow);
    document.addEventListener('mousemove', function (e) {
      glow.style.transform = 'translate(' + (e.clientX - 160) + 'px,' + (e.clientY - 160) + 'px)';
    }, { passive: true });
  }

  /* ---------- scroll progress bar ---------- */
  var bar = document.createElement('div');
  bar.className = 'scroll-progress';
  bar.setAttribute('aria-hidden', 'true');
  document.body.prepend(bar);
  function onScroll() {
    var h = document.documentElement;
    var max = h.scrollHeight - h.clientHeight;
    bar.style.width = (max > 0 ? (h.scrollTop / max) * 100 : 0) + '%';
    document.body.classList.toggle('scrolled', h.scrollTop > 10);
  }
  document.addEventListener('scroll', onScroll, { passive: true });
  onScroll();

  /* (3D tilt removed - it forced layout reads on every mousemove and made
     the whole site feel laggy) */

  /* ---------- button press ripple ---------- */
  document.addEventListener('click', function (e) {
    var btn = e.target.closest('.btn,.quick button');
    if (!btn) return;
    var rect = btn.getBoundingClientRect();
    var rip = document.createElement('span');
    rip.className = 'ripple';
    var size = Math.max(rect.width, rect.height) * 1.6;
    rip.style.width = rip.style.height = size + 'px';
    rip.style.left = (e.clientX - rect.left - size / 2) + 'px';
    rip.style.top = (e.clientY - rect.top - size / 2) + 'px';
    btn.style.position = 'relative';
    btn.style.overflow = 'hidden';
    btn.appendChild(rip);
    setTimeout(function () { rip.remove(); }, 650);
  });

  /* ---------- staggered reveal delays ---------- */
  document.querySelectorAll('.reveal').forEach(function (el, idx) {
    el.style.transitionDelay = ((idx % 4) * 0.09) + 's';
  });

  /* ---------- number pop when stats update ---------- */
  ['stReady', 'stTotal', 'stToday', 'sideReady', 'sideTotal', 'sideToday',
   'cTotal', 'cReady', 'cPending', 'cFailed', 'cUses'].forEach(function (id) {
    var el = document.getElementById(id);
    if (!el) return;
    var last = el.textContent;
    new MutationObserver(function () {
      if (el.textContent !== last) {
        last = el.textContent;
        el.classList.remove('num-pop');
        void el.offsetWidth; /* restart animation */
        el.classList.add('num-pop');
      }
    }).observe(el, { childList: true, characterData: true, subtree: true });
  });

  /* ---------- reveal on scroll ---------- */
  var revealEls = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window && !reduceMotion) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (en.isIntersecting) { en.target.classList.add('in'); io.unobserve(en.target); }
      });
    }, { threshold: 0.12 });
    revealEls.forEach(function (el) { io.observe(el); });
  } else {
    revealEls.forEach(function (el) { el.classList.add('in'); });
  }

  document.body.classList.add('fx-ready');
})();
