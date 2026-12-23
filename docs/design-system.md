# Signal Desk: Servox interface design contract

**Status:** Adopted design baseline. **Scope:** the self-hosted web panel, not its CLI.
[The product specification](../tech.en.md) (§§6, 17, 19) remains authoritative.
This document fixes the visual language; it does not mark unimplemented screens, controls or data as available.

## The decision

Build a quiet, compact operator's console. A user should be able to answer three questions without hunting: **what am I looking at, what state is it in, and what can I safely do next?** A narrow instrument strip, left-aligned text, tabular readings and clearly separated action areas do the work. The signature is a small **Signal Desk notch**: two offset horizontal slots forming a stepped S next to the Servox wordmark. Use the same visual rhythm for the short active-section indicator, not as background decoration.

Use a blue-slate chassis and one ice-blue action accent. Green, amber and red describe states; they are not competing brand colors. No neon glow, glass, ornamental gradients, fake charts, dashboard filler, marketing hero or third-party fonts. The console must remain legible on a small incident-response laptop and on a phone.

## Tokens

Use semantic CSS custom properties, with literal color definitions only in the theme layer. Default dark, explicit light, or follow system using `data-theme`; the system mode must use the same maps as the explicit modes. Do not fetch a theme over the network.

| CSS token | Dark | Light | Role |
|---|---|---|---|
| `--page` | `#111C24` | `#EFF4F5` | Application canvas |
| `--surface` | `#182934` | `#FFFFFF` | Header, fields, panels |
| `--raised` | `#203541` | `#E6EFF2` | Selected row or secondary plane |
| `--fg` | `#ECF3F4` | `#112E3B` | Main text |
| `--muted` | `#ABC0CA` | `#45616D` | Supporting text, chart axes |
| `--border` | `#344B55` | `#C2D3DA` | Decorative dividers only |
| `--control-border` | `#79939F` | `#597782` | Input and interactive outlines |
| `--accent` | `#81CEE1` | `#006581` | Primary action, links, current navigation |
| `--ink` | `#10303D` | `#FFFFFF` | Text on accent |
| `--focus` | `#A5E4F0` | `#065A75` | External keyboard focus ring |
| `--good` | `#93D9AB` | `#216345` | Healthy or successful |
| `--warn` | `#F6C779` | `#795007` | Needs attention |
| `--bad` | `#FFACA6` | `#A3272E` | Error or destructive action |
| `--danger-ink` | `#301419` | `#FFFFFF` | Text on danger |

The three base surfaces are canvas, surface and raised. Calculated minimum WCAG contrast across those surfaces and both themes: main text **11.35:1**, supporting text **5.65:1**, accent text **5.66:1**, control borders **3.94:1**, focus **6.60:1**. Primary button text on its fill is at least **6.61:1**. These are palette checks, not a claim that every rendered state passes; test overlays, disabled states, charts and adjacent boundaries separately. A decorative divider must never be the only indication that a control exists.

Reserve `--chart-0..3` for actual data series. Dark: `#81CEE1`, `#C9B4F1`, `#F6C779`, `#A5BEFA`; light: `#006581`, `#704C9C`, `#795007`, `#395CA5`. Derive subdued area fills independently for both themes. Label or directly distinguish series, with a text summary and togglable legend. Do not treat a position in this sequence as a warning or severity.

## Type and geometry

- Use local system UI fonts with Latin and Cyrillic coverage. Use the local monospace stack only for terminals, logs, code, literal identifiers and recovery codes. No third-party requests. Use tabular numerals for comparable readings and timestamps; do not make every small label monospace.
- Text scale in CSS pixels at the default font size: page title 28/34 (up to 36/42 on wide screens), section heading 20/26, body and form text 16/24, labels and table cells 14/20. Section titles use sentence case; reserve weights 600–700 for hierarchy or a selected item.
- Spacing steps: 4, 8, 12, 16, 24, 32, 48. Controls: 6px corner; groups: 10px; status dots: circular. Flat surfaces with one divider or one boundary per region, not nested piles of cards. Shadow only where an overlay needs separation.
- At wide sizes align header and content to the same grid, max 80rem; keep the auth task at 26–28rem and long copy under 72 characters per line. Use 16px outer gutters on small screens, increasing to 32px. Row height about 40px on desktop; 44px interactive targets on touch where practical, never below the product's 24×24 CSS px minimum. Wrapping must increase row height.

## Patterns by task

| Task | Composition and behavior |
|---|---|
| Public overview | The brand, current section and theme control form a compact top bar. Show a real panel health result and a “check again” action in a single status strip. A checking state is neutral, not green. Do not expose protected fleet or account data or invent online hosts. Keep the existing guest sign-in and authenticated navigation behavior. |
| Sign-in / setup / second factor | One left-aligned task column. Title, short instruction, visible labels above fields, field-local errors, one primary submit. Keep password visibility available and named. In setup, QR, manual key and code entry follow reading order. Never render a real secret in a screenshot, example, toast or status message. |
| Recovery | Explain that recovery codes are shown once; retain keyboard-selectable text and the explicit acknowledgement. No automatic clipboard access, auto-copy, masked-until-hover content or decorative QR treatment. |
| Profile | Read from identity and preferences to security to sessions. Group related controls; only one primary action per form. Render sessions as aligned rows, mark the current one in words, keep revoke actions distinct from ordinary navigation. |
| Users | Make the list and the selected record the working surface; keep creation available and group destructive operations separately. Show role and state in text. On wide screens a list + detail layout is appropriate; on narrow screens detail follows the selection control in reading order. Never display actions a role is not permitted to use. |
| Future fleet and operations | Introduce only when the corresponding slices ship. Group real health, alerts and jobs in shared-alignment rows. A real problem outranks a decorative metric. Keep timestamps locally formatted with UTC available on focus/hover; actual metric values, units and textual state must remain visible alongside charts. No mock activity or inferred host health. |

Below **640px**, data tables become labeled record cards, not a shrunken desktop table. At **320px**, page chrome fits without horizontal scrolling; only a terminal or intrinsically wide data region may scroll inside its own labeled container. As server navigation grows, use the narrow-screen dropdown required by §6. Keep the tab sequence identical to the visual reading order; never use CSS order to move focusable controls past one another.

## Interaction and accessibility

- Reuse the frozen Svelte primitives in `web/src/lib/ui`. No new component library, design-system dependency, icon pack, external stylesheet or relaxed CSP. Keep the decorative brand mark hidden from assistive technology; the wordmark is text.
- An active navigation item has a short indicator **and** `aria-current`. A status combines a dot/shape with localized text. A destructive button names the action; retain the product's confirmation and step-up requirements. Use borders, text and structure as well as color.
- Visible focus: 3px outline, 3px offset, room on all sides. Retain the skip link, native form labels and errors bound to their actual inputs, the single meaningful page heading, modal focus return and terminal escape path. In forced-colors mode use system focus colors rather than hiding the indicator.
- Four states for each real data region: loading with reserved space, empty with a relevant next action, failure with a local retry, success with polite feedback. Only genuinely critical alerts interrupt. Announcements must not include credentials. Motion is brief feedback to input (about 120–180ms); remove decorative transitions for reduced motion. No perpetual LED pulse.
- Respect locale and theme selection. Every visible string comes from the typed dictionary, including empty states and labels. Do not truncate meaningful Russian labels, long account names or recovery strings; wrap where possible. Do not add English product labels ahead of the translation slice.

## Adoption and verification

1. Put theme tokens in `web/src/style.css` / `web/src/primitives.css`; keep the existing token names consumed by uPlot and xterm. Style `AppShell.svelte`, buttons, fields, tables, dialogs, badges and status dots with the shared tokens.
2. Apply layout classes to `web/src/routes/Panel.svelte`, `AuthForm.svelte`, `RecoverySheet.svelte`, `profile/Profile.svelte` and `users/Users.svelte`. Preserve the existing requests, role checks and session behavior; this is not an authentication rewrite.
3. In the project's Playwright/axe jobs, verify dark, light and system mode; widths 320, 768 and 1440; 200% zoom/reflow; keyboard-only setup/login → 2FA → profile → users, visible focus, ordinary and destructive actions, error/retry and disabled states. At 320px there must be no page overflow. At the 639/640 boundary verify labeled cards switch to a real table. Check terminal/command surfaces only against the existing local fixtures. Capture representative screenshots from synthetic data, not from an operator's preview. Do not publish screenshots that can contain an enrollment QR, recovery or setup key, real user name or session address; render sensitive regions as placeholders or omit those frames.
4. An automated contrast/axe pass is not equivalent to a screen-reader review. Record any unverified manual checks rather than claiming conformance.

### Design provenance

This is an original Servox decision, not a downloaded theme. [UI/UX Pro Max's design workflow](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/.claude/skills/ui-ux-pro-max/SKILL.md) prioritizes accessible interaction. Its [operational dashboard style records](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/src/ui-ux-pro-max/data/styles.csv) and [product reasoning dataset](https://github.com/nextlevelbuilder/ui-ux-pro-max-skill/blob/main/src/ui-ux-pro-max/data/ui-reasoning.csv) informed the compact layout, data hierarchy and labeled live states. Servox deliberately keeps the specification's system fonts, restrained motion, dark default, text equivalents and mobile rules instead of copying a stock palette or visual effect. No external skill code or design assets are required at runtime.
