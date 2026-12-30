# README banner sources

Edit the live `<text>` in these SVGs. Publish outlined copies in `docs/assets/banners/` so the banners do not depend on the viewer’s installed fonts.

## Fonts

Both families are licensed under the SIL Open Font License 1.1. Download the original variable fonts outside the repository; do not add font binaries to the project.

| Face | Official Google Fonts file | License and attribution |
| --- | --- | --- |
| Space Grotesk, weight 700 | [Space Grotesk variable TTF](https://raw.githubusercontent.com/google/fonts/main/ofl/spacegrotesk/SpaceGrotesk%5Bwght%5D.ttf) | [OFL — The Space Grotesk Project Authors](https://github.com/google/fonts/blob/main/ofl/spacegrotesk/OFL.txt) |
| IBM Plex Sans, weights 600 and 400 | [IBM Plex Sans variable TTF](https://raw.githubusercontent.com/google/fonts/main/ofl/ibmplexsans/IBMPlexSans%5Bwdth,wght%5D.ttf) | [OFL — IBM Corp.](https://github.com/google/fonts/blob/main/ofl/ibmplexsans/OFL.txt) |

## Regenerate

1. Load each font by file with FreeType (`FT_New_Face`). Set `wght` to the SVG `font-weight` (default 400) using `FT_Set_Var_Design_Coordinates`; leave the other axes at their defaults. Check each character with `FT_Get_Char_Index` and fail on missing glyphs. IBM Plex Sans supplies all Cyrillic; Space Grotesk is only used for `Tikra`.
2. Shape each line with HarfBuzz at the same variation coordinates, using the banner language (`en`, `ru`, `es`, or `pt-BR`). Scale advances and offsets from font units by `font-size / unitsPerEm`, invert the Y offsets for SVG, and apply the source `letter-spacing` between clusters. Extract glyph outlines at those positions with `cairo_ft_font_face_create_for_ft_face`, `cairo_glyph_path`, and `cairo_copy_path`. Disable hinting and bitmap glyphs.
3. Replace each `<text>` with one filled SVG path. Keep the original fill and anchor it at the text baseline with `transform="translate(x y)"`. Round path coordinates to two decimals. Do not round-trip the entire SVG through a renderer: preserve the artwork, viewBox, language, title, and description.
4. Parse the output as XML and render the source (with the approved fonts available) and outlined copy at 1200 px and 360 px wide. Check that the text fits, its placement matches the source, and the published copy contains no text elements, font binaries, or raster images.
