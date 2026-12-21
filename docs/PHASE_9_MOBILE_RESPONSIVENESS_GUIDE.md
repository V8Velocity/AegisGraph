# Phase 9 Guide: Mobile & Tablet Responsiveness Overhaul

Phase 9 brings full **mobile phone (`360px`, `375px`, `390px`, `430px`)**, **tablet (`768px`, `1024px`)**, and **desktop (`1280px`–`1440px+`)** responsiveness across every AegisGraph page, drawer, chart, and interactive graph canvas — with **zero horizontal page overflow** and **zero clipped text**.

---

## 1. Responsive Breakpoint Strategy

AegisGraph follows Tailwind CSS mobile-first breakpoints consistently across all 9 routes:

| Breakpoint | Min Width | Primary Target Devices | Key Layout Behavior |
|---|---:|---|---|
| **Base (`default`)** | `0px` (`360px`–`639px`) | Mobile phones (iPhone SE, 14/15/16 Pro, Pixel, Galaxy) | Single-column KPIs & cards, `60px` sticky navbar + slide-over navigation drawer, full-width inputs/selects, horizontally scrollable filter pills, `40px` touch targets, `break-all` hostnames/URLs, stacked Attack Graph (`440px` height) + Inspector below. |
| **`sm`** | `640px` | Large phones / small tablets (landscape) | 2-column KPI cards, 4-column vendor strip, donut ring + legend side-by-side, inline action controls, `520px` graph canvas, `max-w-lg` slide-over Evidence Drawer. |
| **`md`** | `768px` | iPad Portrait / Android Tablets | Inventory list rows transition from mobile cards back to crisp horizontal editorial rows, expanded detail panels restore `pl-11` alignment, corner Graph Minimap re-enabled (`hidden md:block`), `max-w-xl` Evidence Drawer. |
| **`lg`** | `1024px` | iPad Landscape / Small Laptops | 5-column KPI grid on Overview, 12-column Chart / Timeline / Graph+Inspector splits (`lg:col-span-8` + `lg:col-span-4`), `660px` graph canvas, `Expand Canvas` toggle enabled, `max-w-2xl` Evidence Drawer. |
| **`xl`** | `1280px` | Standard Laptops (`1280px`–`1440px`) | Single-line `56px` desktop Navbar (`Overview` through `Ops & Eval` + Demo/Live toggle + `Run Passive Scan` CTA), mobile hamburger drawer hidden. |
| **`2xl`** | `1536px` | Wide Monitors | Full `PASSIVE · AUTHORIZED` governance pill displayed inline alongside the wordmark in the desktop top bar. |

---

## 2. Global Overflow Prevention & Mobile Navigation Drawer

### Zero Horizontal Overflow (`layout.tsx` + `globals.css`)
- `overflow-x-hidden` is enforced on `<html>`, `<body>`, the outer layout wrapper, and `<main id="main-content">` so long hostnames, API endpoints, SVG charts, or React Flow nodes never trigger sideways page scrolling on narrow phones.
- All grid children hosting charts, cards, or expandable panels include `min-w-0` so flex/grid items can shrink smoothly inside narrow viewports.
- Added a clean `.no-scrollbar` utility class for horizontally scrollable pill rows (`Assets`, `APIs`, `CVEs`, `Supply Chain`, `Drift`, `Threat Intel`, `Graph Layers`, and `Ops` tabs).

### Mobile & Tablet Sticky Navbar + Slide-Over Drawer (`components/Navbar.tsx`)
- **Desktop (`>= 1280px / xl`):** Unchanged single-line architectural bar with all 9 routes, `Demo / Live` toggle, RBAC role chip (when non-Admin), and `Run Passive Scan` pill CTA.
- **Mobile & Tablet (`< 1280px`):**
  - Compact `60px` sticky top bar: Left = `AegisGraph` dual-disc logo + compact `PASSIVE` dot pill; Right = compact `Scan` primary CTA + accessible `40×40px` Hamburger button (`Menu` / `X`, `aria-expanded`, `aria-controls="mobile-nav-drawer"`).
  - Tapping the hamburger slides in a full-height `320px` right-hand drawer featuring:
    1. `PASSIVE · AUTHORIZED` governance pill + active RBAC role badge.
    2. Full-width `Demo Snapshot / Live Passive` execution mode toggle.
    3. All 9 routes (`Overview`, `Attack Graph`, `Assets`, `APIs`, `CVEs`, `Supply Chain`, `Drift`, `Threat Intel`, `Ops & Eval`) with `44px` touch height and active cobalt highlight.
    4. Sticky footer `Run Passive Scan` action button.
  - **Auto-Close & Accessibility:** Automatically closes whenever any link is tapped (`pathname` listener + `onClick`), locks background scroll while open, and closes on `Escape` or backdrop tap.

---

## 3. Page-by-Page Mobile Enhancements

| Route / Component | Mobile & Tablet Upgrades Implemented |
|---|---|
| **Overview (`/`)** | Stacked header controls with full-width Scope `<select>`, visible mobile `Live Scan` domain input, 2-column `Load Demo` / `Day-2 Drift` CTA pair; `grid-cols-1 sm:grid-cols-2 lg:grid-cols-5` KPIs; `min-w-0` Donut & Trajectory charts with wrapping tab toggles; **Top 5 Priority Findings** reflow into vertical editorial cards on `< md` (`#01 · CRITICAL · B-RISC` top row, wrapped title/hostname, bottom `Confidence + Evidence` bar, full-width `pl-0` B-RISC breakdown on expand). |
| **Attack Graph (`/graph`)** | Full-width stacked `Focused View / Full` switcher, Vendor `<select>`, and `Simulate Breach` CTA on mobile; horizontally scrollable Layer pills; `grid-cols-1 lg:grid-cols-12` split placing the `h-[440px] sm:h-[520px] lg:h-[660px]` deep-cobalt canvas above the Inspector; corner `<MiniMap />` hidden on `< md`; touch-friendly `36px` zoom/fit/reset/fullscreen dock; `resize` + `orientationchange` auto-`fitView({ padding: 0.16 })`; natural mobile page scrolling in Breach Simulator attack paths (no nested scroll traps). |
| **Assets, APIs & CVEs (`/assets`, `/apis`, `/vulnerabilities`)** | Stacked headers with wrapping KPI counters; horizontally scrollable filter pills + full-width search/select controls; zero negative-margin mobile clipping (`px-1 sm:-mx-4 sm:px-4`); `break-all` hostnames & API endpoints; bottom action bar on `< md` with `40px` `Evidence` buttons; `pl-0 md:pl-11` expanded panels. |
| **Supply Chain, Drift, Threat Intel & Ops (`/supply-chain`, `/drift`, `/threat-intel`, `/ops`)** | Horizontally scrollable category/status/sub-tab strips; mobile-friendly Role Switcher pill on `/ops`; responsive `76px` baseline/AI comparison bar labels on `360px` phones; full-width SIEM CEF/JSON & Webhook toolbar buttons; `whitespace-pre-wrap break-all overflow-x-auto text-xs` on every `<pre>` JSON/code block. |
| **Evidence Drawer (`EvidenceDrawer.tsx`)** | Responsive width `w-full sm:max-w-lg md:max-w-xl lg:max-w-2xl`, `40×40px` sticky close button, safe word-breaking on long titles/subtitles, wrapped `<pre>` JSON blocks, and `40px` touch-friendly footer buttons (`Create Ticket`, `Copy Summary`, `Export JSON`). |

---

## 4. Quick Chrome DevTools Verification Steps

1. Start the stack (`docker compose up` or `npm run dev` inside `/frontend`) and open `http://localhost:3000`.
2. Open Chrome DevTools (`F12`) and toggle **Device Toolbar** (`Ctrl + Shift + M`).
3. Test the following exact widths across `/`, `/graph`, `/assets`, `/apis`, `/vulnerabilities`, `/supply-chain`, `/drift`, `/threat-intel`, and `/ops`:
   - **Mobile Narrow:** `360 × 800` and `375 × 812` (iPhone SE / Mini)
   - **Mobile Standard:** `390 × 844` (iPhone 14/15/16) and `430 × 932` (Pro Max)
   - **Tablet:** `768 × 1024` (iPad Portrait) and `1024 × 768` (iPad Landscape)
   - **Laptop:** `1280 × 800` and `1440 × 900`
4. Verify zero horizontal overflow in the DevTools Console on any page:
   ```js
   document.documentElement.scrollWidth <= window.innerWidth
   ```
   (Should return `true` at every viewport width.)
5. Tap the top-right **Hamburger Menu** (`< 1280px`), switch `Demo / Live`, navigate to `/graph`, rotate device orientation to confirm automatic `fitView`, and tap **Evidence** on any row to verify full-width mobile drawer readability.
