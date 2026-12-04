# README preview renders

Real GitHub renders of `README.md` from branch `redesign/profile-2026`,
captured with Playwright/Chromium from the GitHub blob view.

The sticky GitHub file header was hidden for the screenshot only. GitHub
typography, colors, spacing, image scaling, and links are unchanged. No local
Markdown imitation was used.

## Phase 3 (current)

Captured at commit `e920cb9`. The desktop render is **2315 px** at the 861 px
article column, **20.4% shorter** than the phase-2 2909 px render.

| File | Width | Theme | Article column | Height |
|---|---|---|---|---|
| `v3-readme-light-1280.webp` | 1280 px | light | 861 px | 2315 px |
| `v3-readme-dark-1280.webp` | 1280 px | dark | 861 px | 2315 px |
| `v3-readme-dark-768.webp` | 768 px | dark | 670 px | 2168 px |
| `v3-readme-light-360.webp` | 360 px | light | 294 px | 2151 px |
| `v3-readme-dark-390.webp` | 390 px | dark | 324 px | 2160 px |

## Phase 2 (preserved for link stability)

Captured at commit `f72f6f5` (861 px article column, 2909 px tall).

| File | Width | Theme | Article column |
|---|---|---|---|
| `readme-light-1280.webp` | 1280 px | light | 861 px |
| `readme-dark-1280.webp` | 1280 px | dark | 861 px |
| `readme-dark-768.webp` | 768 px | dark | 670 px |
| `readme-light-360.webp` | 360 px | light | 294 px |
| `readme-dark-390.webp` | 390 px | dark | 324 px |

The phase-2 files can be deleted after the phase-3 design is approved. These
files are review artifacts, not part of the profile README.