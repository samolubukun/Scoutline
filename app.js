(() => {
  const html = document.documentElement;
  const themeBtn = document.getElementById('themeToggle');
  const heroShot = document.getElementById('heroShot');

  const applyTheme = (theme) => {
    html.dataset.theme = theme;
    try { localStorage.setItem('scoutline.site.theme', theme); } catch {}
    if (heroShot) {
      heroShot.src = theme === 'light' ? heroShot.dataset.light : heroShot.dataset.dark;
    }
  };

  try {
    const saved = localStorage.getItem('scoutline.site.theme');
    if (saved === 'light' || saved === 'dark') applyTheme(saved);
  } catch {}

  themeBtn?.addEventListener('click', () => {
    applyTheme(html.dataset.theme === 'light' ? 'dark' : 'light');
  });

  // Mobile nav drawer
  const burger = document.getElementById('navBurger');
  const mobileMenu = document.getElementById('mobileMenu');
  burger?.addEventListener('click', () => {
    const open = mobileMenu.hidden;
    mobileMenu.hidden = !open;
    burger.setAttribute('aria-expanded', String(open));
  });
  mobileMenu?.querySelectorAll('a').forEach((a) => {
    a.addEventListener('click', () => {
      mobileMenu.hidden = true;
      burger?.setAttribute('aria-expanded', 'false');
    });
  });

  // Generic copy helper
  const copyText = async (text, btn) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    const label = btn.querySelector('.copy-label') || btn;
    const prev = label.textContent;
    label.textContent = 'Copied';
    setTimeout(() => { label.textContent = prev; }, 1600);
  };

  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const el = document.getElementById(btn.dataset.copyTarget);
      if (el) copyText(el.textContent.trim(), btn);
    });
  });

  // Interactive Console Tour
  const tourTabs = [...document.querySelectorAll('.tour__tabs [role="tab"]')];
  const tourImg = document.getElementById('tourImg');
  const tourUrl = document.getElementById('tourUrl');
  const tourCap = document.getElementById('tourCaption');

  const selectTour = (tab) => {
    tourTabs.forEach((t) => t.setAttribute('aria-selected', String(t === tab)));
    tourImg.classList.add('is-switching');
    const nextSrc = tab.dataset.shot;
    const pre = new Image();
    pre.onload = () => {
      tourImg.src = nextSrc;
      tourImg.alt = tab.dataset.caption;
      tourImg.classList.remove('is-switching');
    };
    pre.src = nextSrc;
    tourUrl.textContent = `scoutline.northstar.internal/${tab.dataset.url}`;
    tourCap.textContent = tab.dataset.caption;
  };

  tourTabs.forEach((tab, idx) => {
    tab.addEventListener('click', () => selectTour(tab));
    tab.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') {
        const next = tourTabs[(idx + 1) % tourTabs.length];
        next.focus();
        selectTour(next);
      } else if (e.key === 'ArrowLeft') {
        const prev = tourTabs[(idx - 1 + tourTabs.length) % tourTabs.length];
        prev.focus();
        selectTour(prev);
      }
    });
  });

  // Lightbox
  const lightbox = document.getElementById('lightbox');
  const lbImg = document.getElementById('lightboxImg');
  const lbCap = document.getElementById('lightboxCap');
  const openLB = (src, cap) => {
    lbImg.src = src;
    lbImg.alt = cap;
    lbCap.textContent = cap;
    lightbox.hidden = false;
  };
  const closeLB = () => { lightbox.hidden = true; };

  document.getElementById('tourZoom')?.addEventListener('click', () => openLB(tourImg.src, tourCap.textContent));
  tourImg?.addEventListener('click', () => openLB(tourImg.src, tourCap.textContent));
  document.getElementById('lightboxClose')?.addEventListener('click', closeLB);
  lightbox?.addEventListener('click', (e) => { if (e.target === lightbox) closeLB(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !lightbox.hidden) closeLB(); });

  // 6-Stage Pipeline Switcher
  const stages = [
    {
      chip: 'STAGE 01 · PRE-EGRESS',
      title: 'Strict CIDR & DNS boundary enforcement',
      desc: 'Every target IP, CIDR (up to /16 IPv4 or /112 IPv6), and hostname must match your declared Boundaries allowlist. Hostnames are resolved and every resolved IP is verified inside allowed ranges before any probe is transmitted. Unknown YAML keys fail fast.',
      meta: ['<strong>Guardrail:</strong> Zero out-of-scope egress', '<strong>Bypass:</strong> Not permitted'],
    },
    {
      chip: 'STAGE 02 · DISCOVERY',
      title: 'Rate-limited TCP & UDP service discovery',
      desc: 'Unprivileged TCP connect probes scan ~140 common ports (or your custom list) paced by both a global rate limit and a per-target-IP token bucket. Eight common UDP services are checked as well; raw printer ports (9100–9107) receive zero payload and ICS ports are skipped unless requested.',
      meta: ['<strong>Default pace:</strong> Global + per-IP bucket', '<strong>Gentle mode:</strong> Serial 20 req/s'],
    },
    {
      chip: 'STAGE 03 · FINGERPRINTING',
      title: 'Banners, silent handshakes & Recog XML',
      desc: 'Identifies products, versions, embedded components, CPEs, and host OS using 220 YAML signature rules, 3,685 Rapid7 Recog patterns, TLS certificates, web favicons, and silent protocol handshakes for SMB, SQL Server, MongoDB, RDP, AMQP, MQTT, PostgreSQL, and Redis.',
      meta: ['<strong>Signatures:</strong> 220 YAML + 3,685 Recog', '<strong>Active probes:</strong> Skipped under --passive'],
    },
    {
      chip: 'STAGE 04 · SAFE AUDITS',
      title: '92 non-destructive Go & YAML checks',
      desc: 'Detects weak SSH/TLS algorithms, SMBv1 & signing, RDP without NLA, exposed databases and Docker APIs, web backups (.git, .env, backup.sql), passive HTML security headers & cookie flags, DNS/email posture (SPF, DMARC, dangling CNAME), and end-of-support software.',
      meta: ['<strong>HTTP methods:</strong> GET / HEAD / OPTIONS only', '<strong>Redirects:</strong> Never followed'],
    },
    {
      chip: 'STAGE 05 · ADVISORY MATCH',
      title: 'Local feeds & agentless package audits',
      desc: 'Correlates CPEs and optional read-only SSH/WinRM package inventories against local NVD, OSV, and Microsoft MSRC databases. Distribution banners with backport builds stay flagged Unverified build until package inventory confirms or clears them.',
      meta: ['<strong>Privacy:</strong> Bulk local feed sync', '<strong>Credentials:</strong> AES-256-GCM encrypted'],
    },
    {
      chip: 'STAGE 06 · RISK SCORING',
      title: 'Exploit-first 0–100 composite ranking',
      desc: 'Ranks every exposure with CISA KEV active exploits first, FIRST EPSS 30-day probability next, then CVSS base score. Completed runs automatically compute drift against the prior baseline and trigger HMAC-SHA256 webhooks and branded PDF exports.',
      meta: ['<strong>Signals:</strong> KEV · EPSS · CVSS', '<strong>Outputs:</strong> PDF, CSV, HTML, MD, TXT'],
    },
  ];

  const pipeTabs = [...document.querySelectorAll('.pipeline__steps [role="tab"]')];
  const pipeChip = document.getElementById('pipeChip');
  const pipeTitle = document.getElementById('pipeTitle');
  const pipeDesc = document.getElementById('pipeDesc');
  const pipeMeta = document.getElementById('pipeMeta');

  pipeTabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      pipeTabs.forEach((t) => t.setAttribute('aria-selected', String(t === tab)));
      const s = stages[Number(tab.dataset.stage)];
      pipeChip.textContent = s.chip;
      pipeTitle.textContent = s.title;
      pipeDesc.textContent = s.desc;
      pipeMeta.innerHTML = s.meta.map((m) => `<span>${m}</span>`).join('');
    });
  });

  // Terminal Tabs
  const termSnippets = {
    serve: `# Clone the repository
git clone https://github.com/samolubukun/Scoutline.git
cd Scoutline

# Build the embedded React console, then compile Go
cd ui && pnpm install && pnpm run build && cd ..
go build -o scoutline ./cmd/scoutline

# Start locally on loopback (omit --http for HTTPS)
./scoutline serve --http`,
    scan: `# Run a scoped assessment from the CLI
./scoutline scan --scope scope.yaml 10.24.10.0/24 10.24.20.0/24

Scanned 2 target(s) in 28.4s: 6 host(s), 16 open port(s), 20 finding(s)
(2 known exploited, 5 likely exploited).

97.0  critical  10.24.20.18:2375  Docker Engine API without TLS
93.0  high      10.24.10.11:443   CVE-2023-44487 in nginx 1.24.0  [KEV]
78.0  high      10.24.10.12:443   Exposed Git metadata (/.git/HEAD)
62.0  high      10.24.20.14:445   SMB message signing not required`,
    sensor: `# Enroll an outbound-only remote sensor into a segmented VLAN
# Copy the single-use command from Sensors → Enroll sensor:
echo 'SC1.<pinned-token>' | scoutline join -
scoutline scanner

# Connects outbound over HTTPS with pinned TLS key
# Zero inbound ports · Zero scan results stored on sensor`,
  };

  const termCode = document.getElementById('termCode');
  const termTabs = [...document.querySelectorAll('.terminal__tabs [role="tab"]')];
  const termCopy = document.getElementById('termCopy');
  let activeTerm = 'serve';

  const setTerm = (key) => {
    activeTerm = key;
    termCode.textContent = termSnippets[key];
    termTabs.forEach((t) => t.setAttribute('aria-selected', String(t.dataset.term === key)));
  };
  setTerm('serve');
  termTabs.forEach((t) => t.addEventListener('click', () => setTerm(t.dataset.term)));
  termCopy?.addEventListener('click', () => copyText(termSnippets[activeTerm], termCopy));

  // Scroll Reveal
  if ('IntersectionObserver' in window) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12 });
    document.querySelectorAll('.reveal').forEach((el) => io.observe(el));
  } else {
    document.querySelectorAll('.reveal').forEach((el) => el.classList.add('is-visible'));
  }
})();
