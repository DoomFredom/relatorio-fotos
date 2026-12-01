# Contrôi — Design system 4.0

## Direction
Editorial operations dashboard, data-first. No decorative gradients, floating marketing hero, or pill-heavy UI. Original customer logo and camera favicon remain untouched.

## Tokens
Canvas #f7f7f5, surface #ffffff, ink #232421, muted #62655e, border #e2e3de, brand #ffc400, chart #e9b500. Dark canvas #161815, surface #20231f, muted #b4b6ad, border #383b36. Yellow marks selected controls and primary actions. Positive #267447, negative #a83b32; values retain signs so color is not the only signal. Manrope 400–800, tabular numerals, 32px page titles, 15px section titles, 12–13px labels. 6–8px radii; flat panels, 1px borders, restrained shadows. Use a consistent 4/8px spacing rhythm.

## Components
Integrated sidebar, active indicator, compact metric matrix, real six-month chart, folder distribution, date-grouped records, accessible named month arrows, folder picker with count feedback. One primary action per area. Keep readable focus, labels, reduced motion, native keyboard interactions, and mobile overflow contained. Preserve original authentication, ownership policies, data calculations and CSV/PDF actions. Never display sample numbers as real data.

## References consulted
- Taste Skill: https://github.com/Leonxlnx/taste-skill/blob/main/skills/taste-skill/SKILL.md — restraint and visual review; website-specific marketing rules not applied to authenticated dashboard.
- Vercel: https://github.com/vercel-labs/web-interface-guidelines — accessible names, focus, responsive controls, direct copy.
- Awesome Design MD: https://github.com/VoltAgent/awesome-design-md — explicit reusable design tokens and component rules.
- Playwright CLI: https://github.com/microsoft/playwright-cli/blob/main/skills/playwright-cli/SKILL.md — browser QA procedure. CLI not executed in this update; no authenticated end-to-end test claimed.

## QA acceptance
Check 1440, 1024, 768 and 390px widths in both themes. Verify login, keyboard navigation, month arrows, folder selection, creation, search, detail dialog, deletion confirmation, CSV and PDF. Use mock data for automated tests; do not modify production records. Taste gate and browser validation pending.
