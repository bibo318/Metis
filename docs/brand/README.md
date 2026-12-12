# Metis brand kit

![Metis](metis-banner.svg)

## The name

**Μῆτις (Mêtis)** is the Greek goddess of wisdom and cunning counsel, an Oceanid, the daughter of Oceanus and Tethys. She was the **first wife of Zeus** and the **mother of Athena**. Hesiod calls her wiser than all gods and mortals; when she was carrying Athena, Zeus swallowed her, and Athena was later born from his head. The Greeks used *mētis* for the practical intelligence of the craftsman, the navigator and the hunter: seeing the whole situation, finding the thread through it and acting at the right moment.

That is the job of a threat intelligence workbench: take a hash, a domain or an address, look at it from many sources, and give the analyst counsel instead of a pile of raw lookups.

## The mark

| Part | Meaning |
|---|---|
| Almond eye | Vigilance and insight: the analyst's view over an indicator |
| Spiral iris | The thread of thought, followed inward to the centre (the labyrinth, the Ionic volute) |
| Gold and Aegean cyan | Gold for wisdom and the existing accent of the interface, cyan for the sea the Oceanid comes from |
| `METIS` in inscription capitals | Carved Greek and Roman lettering |
| `ΜΗΤΙΣ` | The goddess's name in Greek capitals |

## Colours

| Name | Value | Use |
|---|---|---|
| Gold | `#FFCC00` (gradient `#FFE585` → `#FFCC00` → `#C98F00`) | Mark outline, wordmark, interface accent |
| Aegean cyan | `#22D3EE` (iris gradient `#6FEAFF` → `#1CBBDA` → `#0A5C78`) | Iris, Greek lettering |
| Night | `#0A0E17` (gradient `#14203A` → `#070A12`) | Backgrounds, app icon |
| Slate | `#94A3B8` | Tagline and secondary text |

## Typography

- `METIS`: Cinzel Bold (SIL Open Font License 1.1, The Cinzel Project Authors), converted to outlines.
- `ΜΗΤΙΣ`: GFS Didot (SIL Open Font License 1.1, Greek Font Society), converted to outlines.
- Tagline: Inter Medium (SIL Open Font License 1.1, The Inter Project Authors), converted to outlines.

All lettering in the SVG files is outlined, so the images look the same everywhere, including on GitHub where an SVG shown through `<img>` cannot load fonts. The interface itself keeps its own fonts.

## Files

SVG files are the source. PNG and ICO files are rendered from them.

| File | Use |
|---|---|
| `metis-mark.svg` | The eye on its own, transparent background. Shown above the title of the home page. |
| `metis-icon.svg` | The eye on a rounded night-blue square: app icon, login card. |
| `metis-icon-small.svg` | Simplified eye (no spiral, a highlight on the pupil) for 16 to 48 px: favicon, sidebar. |
| `metis-icon-square.svg` | Full-bleed square for `apple-touch-icon` and the maskable Android icon, where the system rounds or crops the shape. |
| `metis-logo.svg` | Horizontal lockup: icon, `METIS`, `ΜΗΤΙΣ`. For dark backgrounds. |
| `metis-banner.svg` | Header of the README (1280 × 400). |
| `metis-social.svg` | Social preview and Open Graph image (1280 × 640). |
| `*.png` | Raster exports of the files above. |

Where the files end up:

| Destination | Files |
|---|---|
| `frontend/` | `favicon.svg`, `favicon.ico` (16, 32, 48 px), `favicon-16x16.png`, `favicon-32x32.png`, `apple-touch-icon.png`, `android-chrome-192x192.png`, `android-chrome-512x512.png`, `android-chrome-maskable-512x512.png`, `metis-mark.svg`, `site.webmanifest` |
| `website/public/` | `favicon.ico`, `apple-touch-icon.png`, `images/brand-banner.png`, `logos/mantis.png` (the filename is kept because the landing page refers to it) |

## Using the logo

- Put the gold lettering on dark backgrounds only. On a light page use the icon version, which carries its own dark square.
- Keep clear space around the mark of at least a quarter of its height.
- Below 48 px use `metis-icon-small.svg`; the spiral disappears at that size.
- Do not recolour, stretch, rotate or add effects to the mark.
- In running text write **Metis**. In the interface title and in the wordmark write **METIS**.

## Regenerating the images

Edit the SVG files, then render every raster and the ICO files with Playwright and Chromium:

```bash
node scripts/render_brand_assets.js          # writes the PNG and ICO files
node scripts/render_brand_assets.js --check  # only lists what it would write
```

The script needs the `playwright` package (set `NODE_PATH` to the folder that contains it if it is installed globally).
