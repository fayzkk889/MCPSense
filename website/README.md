# MCPSense website

A static, MIT-licensed website for **mcpsense.site**. It shows the whole product: the scanner that checks servers, code, dependencies and skills before you trust them, and the live protection that checks actions while an agent works. Prompt injection is one of the things covered, not the whole story. The film shows a single attack. The mark is an M whose valley holds a ball, and the film, the homepage and the favicon use the same shape (`brand.mjs`).

Yellow means "held, waiting for you". It is not decoration. Red appears only for a blocked action. Claims come from `docs/guard.md`, and the results are always shown with what got through. The answers in "See what it does" are copied from the released program: capture them again when they change.

No framework, account or database is used. The film plays muted, pauses out of view and stays still for visitors who prefer reduced motion. The source adds no analytics; the existing Cloudflare Web Analytics integration remains permitted by the content security policy.

## Build, test, preview

Requires Node.js 22+ on the **maintainer's build machine**. Website visitors need only a browser.

```sh
node website/build.mjs
node --test website/test/*.test.mjs
# Run every command shown on the site and in the docs, against this checkout
node scripts/published-commands.cjs
# Right before uploading: the same, against the version npm serves today
node scripts/published-commands.cjs --published
node website/server.mjs
# After deployment, compare actual public responses with the built upload
node website/verify-public.mjs
```

Open the printed loopback URL. The development server is not deployed. `website/dist/` contains the entire uploadable site: twelve HTML pages, local CSS/JavaScript/SVG, RSS, a sitemap, robots and Cloudflare security headers. It is ignored by Git and rebuilt from tracked sources.

## Content and release truth

- `content.mjs`: articles, release records and the dated public-channel snapshot.
- `build.mjs`: shared layouts and generated HTML, feed and headers.
- `views/home.mjs`: the homepage. `views/protection.mjs` and `views/mcp-guide.mjs`: parts of the guide.
- `brand.mjs`: the logo.
- `src/`: presentation and browser interactions.
- `src/film.js`: plays, pauses and unmutes the film.
- `src/fonts/`: self-hosted Mona Sans and Commit Mono with their SIL Open Font Licenses. The fonts retain that separate license; project code remains MIT. No visitor request goes to a font CDN.
- Blog articles are dated engineering notes. Their sources and historical limitations remain explicit.
- A browser shows “Latest stable” only after npm **and** GitHub agree on a valid public, non-prerelease version. A mismatch is visible. An outage retains a dated snapshot rather than claiming freshness.
- If both channels move beyond the saved snapshot, the changelog links to the newer public release and retires a superseded candidate entry. Update the detailed editorial release notes in `content.mjs` after an approved release.
- npm and Go are independent install routes. `@latest` refers to published releases, not a source branch. The dated snapshot is 0.7.0, verified on npm and GitHub on 23 December 2026. A null candidate means no unpublished candidate is advertised.

## Existing Cloudflare hosting

The existing **mcpsense** Worker is an assets-only service, with **mcpsense.site** as its existing custom domain. Keep that project and audience. It uses the same direct static-upload approach as the Lore website; no Sites project, migration or extra Worker backend is needed.

After tests and browser review, use its **New deployment → Upload static files** workflow to upload the contents of `website/dist/`, keeping `index.html` at the upload root and preserving the subdirectories. `_headers` applies the content security policy and prevents stale HTML/asset caching. Verify real response headers after deployment; the local server is not proof of Cloudflare configuration.

Keep the prior production version available for Cloudflare rollback. Do not upload repository files, test evidence, credentials or this source folder. Verify `/`, `/docs/`, `/blog/`, each article, `/changelog/`, `/feed.xml`, mobile navigation, copy buttons, release status and a missing path on the actual domain after publication.

Cloudflare prepends its managed crawler policy to `robots.txt`. The public verifier checks that the site's original rules and sitemap remain intact, while comparing other non-HTML assets byte for byte. It also validates real security/cache headers, page headings and the custom 404. A local preview alone does not establish successful deployment.

Website publication does not merge or publish the separate CLI release candidate.
