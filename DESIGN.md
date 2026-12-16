# Parcel interface

## Purpose & content structure
A consumer app surface, operated to send and receive files, not a marketing site. Mood: approachable competence, relief. Screens in operating order:
1. Home: choose files, then set lifetime/privacy; one primary action.
2. Success: copy share URL; distinguish private manage URL; QR secondary.
3. Share: what arrived, constraints, preview, download; abuse reporting secondary.
4. Password gate: unlock without revealing filenames/notes.
5. Manage: status/count, editable rules, irreversible delete isolated.
6. Closed/error, report, terms: plain explanations and a route back.

## Direction (2026-12 restyle: darker, rougher)
Owner asked: no emojis or decorative glyphs, darker colour, less "AI", "clean but not that clean". The interface now reads as a small hand-built utility, not a template.
- Ground: warm ink #171614, panel #1d1c19, field #110f0e, raised #26241f. Lines #34312c / #4a463f do the separating; no shadows, gradients or glass.
- Text: off-white #e6e1d6, muted #a8a296 (~7:1 on ground), dim #8f897d (~5:1, AA). One accent: muted ochre #c9a052 (hover #ddb66a) with ink text on it. Error #e5876b.
- Type: Hanken Grotesk body 15px; headings small (28 h1, 24 gate/mobile h1, 15px section heads); system monospace 12px for metadata: sizes, counts, expiry, limits, captions.
- Shape: 2px radius, 1px borders, 56px header with ruled nav cells. One border per surface: panels keep their outline and column rule, but section heads, the share aside, file-type tags and preview captions have no extra rules; space separates them.
- Spacing (2026-12 cleaner pass): steps of 8 / 16 / 24 / 40. Panels 24px padding (16 on mobile), 16px between fields, 40px above page headings. Inputs and selects are a fixed 40px, matching buttons. Gates and prose left-aligned, not centred.
- Copy: short functional labels ("Upload files", "Link settings", "Password required", "Download"). No slogans, eyebrows, step numbers, arrows or status dots. Errors: "Not found", "Link closed", "Too many requests".
- Text previews render on the dark field colour; QR code keeps a white quiet zone for scanning.

## Previous direction (superseded)
## References and extraction
- Basecamp: warm working environment and human copy; borrow density rhythm and explicit labels, not its branding. 16px body, 24px section headings, 32px working gaps.
- Notion: files/content own the interface; quiet chrome, filled surface separation, simple file rows. Borrow information architecture, 48px actions and non-card listing.
- Cal.com: honest labeled controls and focused single-action gates. Borrow 14px labels, 48px controls, clear keyboard focus.
- Deliberate deviation: asymmetric 6:5 sender workspace with a compact geometric folder/upload drawing and a desaturated forest-ink system, not a dashboard grid.

Alternatives considered: cool technical mono utility (too developer-centric); bright orange consumer/drop canvas (too promotional); warm humanist file workspace (chosen).

## Tokens
Value contrast first: paper #f6f5ef → recessed #eeeee6 → line #d7dcd2 → secondary #626c63 → text #253d36 → ink #163e35. Deep forest action #185c49, pale state #e0e9df; error #9b3d2e. Warm neutrals throughout; no gradients/glass. Background shifts separate square surfaces; no border+radius cards.

Hanken Grotesk variable (self-hosted, OFL) everywhere; native monospace only for bytes/codes. Scale 12 / 14 / 16 / 20 / 24 / 32 / 48 / 64 (32/48 display on small screens). 64px headline, 1.02 line height, -2.6px tracking at desktop; mobile 48px/-1.8px; optical review required. Body 16px/1.5. 4px base unit; 8/16/24/32/40/48/64 spacing; square controls and surfaces, only circular semantic status/lock mark. Width 1184px, 40px desktop and 20px mobile margins. Desktop sender columns 1.2fr / 1fr, 56px gutter; single column at 640px. Minimum interactive height 44px, main buttons 48px. Focus 2px forest with 4px offset; motion 150ms hover only and reduced-motion respected.

Signature: the compact geometric folder/upload drawing provides orientation inside the drop target, not decorative wallpaper. No stock photography: actual file previews carry imagery on receiving surfaces. Shared header is a quiet wordmark and two links; no sidebar needed.

## Review
Capture home desktop/mobile, success, receiving preview, password and manage; critique direction first, then hierarchy, color, layering, type, IA, rhythm, identity, copy, craft. Confirm 375px no horizontal overflow; long filenames wrap; empty/uploading/error/closed states communicate next action. Record the actual critique/fix pass with PR proof.

### Render critique and fix pass
Direction review: the interface serves file sending rather than borrowing a visual costume; warm humanist typography and a focused working surface remain appropriate. First full browser pass at 1440/375/768px found no overflow or JavaScript errors.
- Home — hierarchy/craft: the settings heading inherited an extra 24px margin and slipped below its paired file heading. Added a scoped heading reset. Mobile keeps files before settings; no generic card grid, no purple/glass or rounded outlined surfaces.
- Success — IA/rhythm: the unchanged sender headline repeated above the success panel and pushed the actual link down. Hide the intro after success and give the success surface 40px top spacing.
- Share — craft/density: the sandboxed text frame was blank due to an opaque sandbox origin interacting with framing policy. Permit same-origin in the text sandbox but never scripts; the server still escapes the first 200 KB. Reduce text iframe from 360 to 200px so a short note doesn't create a blank monument. Image preview remains the content-owned focal point.
- Password — type/craft: 48px two-line heading and a 380px form are optically balanced; keep the semantic lock mark, readable secondary explanation and visible focus. No extra decorative boxes.
- Manage — IA/copy: counts and files stay beside settings, destructive action isolated below a divider, explicit started-download semantics. State-preserving custom expiry is visible. No dimension-level layout problem after review.
Grayscale review: ink actions and headlines retain contrast against the pale working surfaces; secondary text is a deliberately dark warm gray, not pale fine print. One forest action color held across screens; red only for destructive/error state. Final captures rerun after fixes.
