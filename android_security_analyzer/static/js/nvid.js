/**
 * nvid.js — NVID Android Security Intelligence
 * Welcome page interactions:
 *   - Canvas particle / network-node background
 *   - Mouse-following light (desktop only)
 *   - Navbar scroll behaviour
 *   - Scroll-triggered card reveals
 *   - CTA button ripple effect
 *   - Smooth page-exit transition
 *   - Reduced-motion awareness throughout
 */

(function () {
  'use strict';

  /* ── Reduced-motion check ──────────────────────────────────── */
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const isTouchDevice = () => window.matchMedia('(hover: none)').matches;

  /* ================================================================
     CANVAS — Particles + network nodes
     Draws a sparse set of glowing dots connected by faint lines when
     close enough.  Stays lean: max ~60 nodes regardless of viewport.
  ================================================================ */
  function initCanvas() {
    const canvas = document.getElementById('nvid-canvas');
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    let W, H, nodes, animId;

    /* -- Colours pulled from CSS vars so they match the palette -- */
    const CYAN   = 'rgba(0, 200, 255,';
    const BLUE   = 'rgba(41, 121, 255,';
    const VIOLET = 'rgba(124, 58, 237,';
    const COLORS = [CYAN, BLUE, VIOLET];

    function resize() {
      W = canvas.width  = window.innerWidth;
      H = canvas.height = window.innerHeight;
      buildNodes();
    }

    function buildNodes() {
      const count = reducedMotion ? 0 : Math.min(55, Math.floor((W * H) / 22000));
      nodes = Array.from({ length: count }, () => ({
        x:  Math.random() * W,
        y:  Math.random() * H,
        vx: (Math.random() - 0.5) * 0.28,
        vy: (Math.random() - 0.5) * 0.28,
        r:  1.2 + Math.random() * 1.6,
        color: COLORS[Math.floor(Math.random() * COLORS.length)],
        alpha: 0.25 + Math.random() * 0.45,
      }));
    }

    function draw() {
      ctx.clearRect(0, 0, W, H);

      const CONNECTION_DIST = 160;

      /* Draw lines between nearby nodes */
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const dx = nodes[i].x - nodes[j].x;
          const dy = nodes[i].y - nodes[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < CONNECTION_DIST) {
            const opacity = (1 - dist / CONNECTION_DIST) * 0.18;
            ctx.beginPath();
            ctx.moveTo(nodes[i].x, nodes[i].y);
            ctx.lineTo(nodes[j].x, nodes[j].y);
            ctx.strokeStyle = `${nodes[i].color}${opacity})`;
            ctx.lineWidth = 0.8;
            ctx.stroke();
          }
        }
      }

      /* Draw nodes */
      for (const n of nodes) {
        /* Outer glow halo */
        const grad = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.r * 5);
        grad.addColorStop(0,   `${n.color}${n.alpha * 0.7})`);
        grad.addColorStop(0.4, `${n.color}${n.alpha * 0.25})`);
        grad.addColorStop(1,   `${n.color}0)`);
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r * 5, 0, Math.PI * 2);
        ctx.fillStyle = grad;
        ctx.fill();

        /* Core dot */
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = `${n.color}${n.alpha})`;
        ctx.fill();

        /* Move */
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < -20)  n.x = W + 20;
        if (n.x > W + 20) n.x = -20;
        if (n.y < -20)  n.y = H + 20;
        if (n.y > H + 20) n.y = -20;
      }

      animId = requestAnimationFrame(draw);
    }

    window.addEventListener('resize', () => {
      cancelAnimationFrame(animId);
      resize();
      if (!reducedMotion) draw();
    });

    resize();
    if (!reducedMotion) draw();
  }

  /* ================================================================
     MOUSE-FOLLOWING LIGHT
     Only on pointer devices (not touch).
  ================================================================ */
  function initMouseLight() {
    if (reducedMotion || isTouchDevice()) return;
    const light = document.getElementById('nvid-mouse-light');
    if (!light) return;

    let targetX = window.innerWidth / 2;
    let targetY = window.innerHeight / 2;
    let curX = targetX;
    let curY = targetY;

    document.addEventListener('mousemove', e => {
      targetX = e.clientX;
      targetY = e.clientY;
    });

    function animateLight() {
      /* Lerp toward target for smooth lag effect */
      curX += (targetX - curX) * 0.08;
      curY += (targetY - curY) * 0.08;
      light.style.left = curX + 'px';
      light.style.top  = curY + 'px';
      requestAnimationFrame(animateLight);
    }
    animateLight();
  }

  /* ================================================================
     NAVBAR — shrink + background on scroll
  ================================================================ */
  function initNavbar() {
    const nav = document.getElementById('nvid-nav');
    if (!nav) return;
    const onScroll = () => nav.classList.toggle('scrolled', window.scrollY > 40);
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
  }

  /* ================================================================
     SCROLL REVEAL — feature cards fade up on scroll into view
  ================================================================ */
  function initScrollReveal() {
    if (reducedMotion) {
      /* Skip animation; just make elements visible */
      document.querySelectorAll('.nvid-feature-card').forEach(el => {
        el.style.opacity = '1';
        el.style.transform = 'none';
      });
      return;
    }

    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry, i) => {
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.18 });

    document.querySelectorAll('.nvid-feature-card').forEach(el => observer.observe(el));
  }

  /* ================================================================
     BUTTON RIPPLE — click effect on the primary CTA
  ================================================================ */
  function initRipple() {
    document.querySelectorAll('.nvid-btn-primary').forEach(btn => {
      btn.addEventListener('click', function (e) {
        if (reducedMotion) return;
        const rect = btn.getBoundingClientRect();
        const size = Math.max(rect.width, rect.height) * 2;
        const x = e.clientX - rect.left - size / 2;
        const y = e.clientY - rect.top  - size / 2;

        const ripple = document.createElement('span');
        ripple.className = 'btn-ripple';
        ripple.style.cssText = `width:${size}px;height:${size}px;left:${x}px;top:${y}px`;
        btn.appendChild(ripple);
        ripple.addEventListener('animationend', () => ripple.remove());
      });
    });
  }

  /* ================================================================
     PAGE-EXIT TRANSITION
     Fade to dark before navigating away so it feels cinematic.
  ================================================================ */
  function initPageTransition() {
    const cover = document.getElementById('nvid-transition-cover');
    if (!cover || reducedMotion) return;

    document.querySelectorAll('a.nvid-exit-link').forEach(link => {
      link.addEventListener('click', function (e) {
        const href = link.getAttribute('href');
        if (!href || href.startsWith('#') || href.startsWith('javascript')) return;

        e.preventDefault();
        cover.classList.add('active');
        setTimeout(() => { window.location.href = href; }, 370);
      });
    });
  }

  /* ================================================================
     SMOOTH SCROLL — "Explore Features" anchor link
  ================================================================ */
  function initSmoothScroll() {
    document.querySelectorAll('a[href^="#"]').forEach(link => {
      link.addEventListener('click', e => {
        const id = link.getAttribute('href').slice(1);
        const target = document.getElementById(id);
        if (!target) return;
        e.preventDefault();
        target.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
      });
    });
  }

  /* ================================================================
     MOBILE NAV TOGGLE
  ================================================================ */
  function initMobileNav() {
    const hamburger = document.getElementById('nvid-hamburger');
    const links     = document.getElementById('nvid-nav-links');
    if (!hamburger || !links) return;

    hamburger.addEventListener('click', () => {
      const open = links.style.display === 'flex';
      links.style.display = open ? 'none' : 'flex';
      links.style.flexDirection = 'column';
      links.style.position = 'absolute';
      links.style.top = '100%';
      links.style.left = '0';
      links.style.right = '0';
      links.style.background = 'rgba(2,11,24,0.97)';
      links.style.padding = '20px 24px';
      links.style.gap = '18px';
      links.style.borderBottom = '1px solid rgba(0,200,255,0.12)';
      hamburger.setAttribute('aria-expanded', String(!open));
    });

    /* Close on outside click */
    document.addEventListener('click', e => {
      if (!links.contains(e.target) && !hamburger.contains(e.target)) {
        links.style.display = 'none';
      }
    });
  }

  /* ================================================================
     LOGO REVEAL ANIMATION (CSS handles it; JS adds the trigger class)
  ================================================================ */
  function initLogoReveal() {
    if (reducedMotion) return;
    const logo = document.getElementById('nvid-logo-main');
    if (!logo) return;
    /* Already animated by CSS — this just ensures it fires after paint */
    requestAnimationFrame(() => logo.classList.add('revealed'));
  }

  /* ================================================================
     BOOT
  ================================================================ */
  function boot() {
    initCanvas();
    initMouseLight();
    initNavbar();
    initScrollReveal();
    initRipple();
    initPageTransition();
    initSmoothScroll();
    initMobileNav();
    initLogoReveal();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }

})();
