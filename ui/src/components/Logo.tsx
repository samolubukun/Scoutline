import type { SVGProps } from 'react';

/** Original geometric emblem for Scoutline: open aperture brackets framing a cool-oxblood sightline diamond. */
export function LogoMark({ className, ...props }: SVGProps<SVGSVGElement>) {
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      className={className}
      aria-hidden="true"
      {...props}
    >
      <rect width="32" height="32" rx="8" fill="var(--accent-fill)" />
      {/* Top-left & bottom-right precision aperture brackets */}
      <path
        d="M8.5 14V10.5C8.5 9.39543 9.39543 8.5 10.5 8.5H14"
        stroke="#FDF7F8"
        strokeWidth="2.1"
        strokeLinecap="square"
      />
      <path
        d="M23.5 18V21.5C23.5 22.6046 22.6046 23.5 21.5 23.5H18"
        stroke="#FDF7F8"
        strokeWidth="2.1"
        strokeLinecap="square"
      />
      {/* Diagonal hairline sightline */}
      <path
        d="M10.5 21.5L21.5 10.5"
        stroke="rgba(253, 247, 248, 0.38)"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      {/* Focal diamond beacon */}
      <rect
        x="16"
        y="11.2"
        width="6.8"
        height="6.8"
        rx="1.2"
        transform="rotate(45 16 11.2)"
        fill="#EE8DA7"
      />
      <circle cx="16" cy="16" r="1.4" fill="#580F24" />
    </svg>
  );
}

/** Original hero illustration for the dark cool-oxblood sign-in and password setup panel. */
export function AuthArtwork() {
  return (
    <svg viewBox="0 0 400 260" fill="none" style={{ width: '100%', maxWidth: 400, height: 'auto' }} aria-hidden="true">
      <defs>
        <radialGradient id="sl-glow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="rgba(220, 106, 136, 0.28)" />
          <stop offset="65%" stopColor="rgba(110, 20, 46, 0.14)" />
          <stop offset="100%" stopColor="rgba(110, 20, 46, 0)" />
        </radialGradient>
        <linearGradient id="sl-beam" x1="60" y1="210" x2="340" y2="50" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="rgba(220, 106, 136, 0)" />
          <stop offset="50%" stopColor="rgba(238, 141, 167, 0.55)" />
          <stop offset="100%" stopColor="rgba(220, 106, 136, 0)" />
        </linearGradient>
      </defs>

      <circle cx="200" cy="130" r="118" fill="url(#sl-glow)" />

      {/* Outer precision aperture arcs */}
      <circle cx="200" cy="130" r="108" stroke="rgba(238, 141, 167, 0.10)" strokeWidth="1" />
      <circle cx="200" cy="130" r="78" stroke="rgba(238, 141, 167, 0.18)" strokeWidth="1" strokeDasharray="3 7" />
      <circle cx="200" cy="130" r="48" stroke="rgba(238, 141, 167, 0.24)" strokeWidth="1" />

      {/* Subtle architectural crosshairs */}
      <line x1="36" y1="130" x2="364" y2="130" stroke="rgba(238, 141, 167, 0.09)" strokeWidth="1" />
      <line x1="200" y1="16" x2="200" y2="244" stroke="rgba(238, 141, 167, 0.09)" strokeWidth="1" />

      {/* Wide frame corner brackets */}
      <path d="M98 78V58H118" stroke="rgba(253, 247, 248, 0.28)" strokeWidth="1.5" strokeLinecap="square" />
      <path d="M302 182V202H282" stroke="rgba(253, 247, 248, 0.28)" strokeWidth="1.5" strokeLinecap="square" />

      {/* Sweeping diagonal sightline */}
      <line x1="60" y1="210" x2="340" y2="50" stroke="url(#sl-beam)" strokeWidth="1.5" />

      {/* Subtle telemetry dots along the perimeter */}
      <circle cx="122" cy="130" r="3" fill="#2A1019" stroke="#C0647E" strokeWidth="1.5" />
      <circle cx="278" cy="130" r="3" fill="#2A1019" stroke="#C0647E" strokeWidth="1.5" />
      <circle cx="200" cy="52" r="3" fill="#2A1019" stroke="#9B4962" strokeWidth="1.2" />
      <circle cx="200" cy="208" r="3" fill="#2A1019" stroke="#9B4962" strokeWidth="1.2" />
      <circle cx="255" cy="75" r="4" fill="#EE8DA7" opacity="0.85" />
      <circle cx="145" cy="185" r="2.5" fill="#DC6A88" opacity="0.6" />

      {/* Center focal Scoutline emblem */}
      <rect x="172" y="102" width="56" height="56" rx="14" fill="#6E142E" stroke="rgba(238, 141, 167, 0.55)" strokeWidth="1.2" />
      <path d="M186 125V119.5C186 117.567 187.567 116 189.5 116H195" stroke="#FDF7F8" strokeWidth="2.8" strokeLinecap="square" />
      <path d="M214 135V140.5C214 142.433 212.433 144 210.5 144H205" stroke="#FDF7F8" strokeWidth="2.8" strokeLinecap="square" />
      <path d="M190 140L210 120" stroke="rgba(253, 247, 248, 0.35)" strokeWidth="1.8" strokeLinecap="round" />
      <rect x="200" y="121.5" width="12" height="12" rx="2" transform="rotate(45 200 121.5)" fill="#EE8DA7" />
      <circle cx="200" cy="130" r="2.4" fill="#580F24" />
    </svg>
  );
}
