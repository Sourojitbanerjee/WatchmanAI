import fs from 'node:fs';
import path from 'node:path';
import { defineConfig, loadEnv, type Plugin, type ResolvedConfig } from 'vite';
import react from '@vitejs/plugin-react';

function normalizeSiteUrl(raw: string | undefined): string | undefined {
  const trimmed = raw?.trim().replace(/\/+$/, '');
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return undefined;
    return `${parsed.origin}${parsed.pathname === '/' ? '' : parsed.pathname}`.replace(/\/+$/, '');
  } catch {
    return undefined;
  }
}

function escapeAttr(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

function safeToken(raw: string | undefined): string | undefined {
  const trimmed = raw?.trim();
  if (!trimmed || !/^[A-Za-z0-9._-]{8,128}$/.test(trimmed)) return undefined;
  return trimmed;
}

/**
 * Env-gated SEO plugin so zero placeholder domains or fake verification tokens
 * ever ship in the built bundle. Configure via Vercel env vars or .env.local.
 */
function watchmanSeoPlugin(mode: string): Plugin {
  const env = loadEnv(mode, process.cwd(), 'VITE_');
  const siteUrl = normalizeSiteUrl(env.VITE_SITE_URL);
  const googleVerify = safeToken(env.VITE_GOOGLE_SITE_VERIFICATION);
  const bingVerify = safeToken(env.VITE_BING_SITE_VERIFICATION);
  let outDir = 'dist';

  return {
    name: 'watchman-seo',
    configResolved(config: ResolvedConfig) {
      outDir = config.build.outDir;
    },
    transformIndexHtml(html) {
      let next = html;
      const tags: string[] = [];

      if (googleVerify) {
        tags.push(`    <meta name="google-site-verification" content="${escapeAttr(googleVerify)}" />`);
      }
      if (bingVerify) {
        tags.push(`    <meta name="msvalidate.01" content="${escapeAttr(bingVerify)}" />`);
      }
      if (siteUrl) {
        tags.push(`    <link rel="canonical" href="${escapeAttr(`${siteUrl}/`)}" />`);
        tags.push(`    <meta property="og:url" content="${escapeAttr(`${siteUrl}/`)}" />`);
        next = next.replaceAll('content="/og-watchmanai.jpg"', `content="${escapeAttr(`${siteUrl}/og-watchmanai.jpg`)}"`);
        next = next.replace(
          /<script type="application\/ld\+json">([\s\S]*?)<\/script>/,
          (_full, jsonBody: string) => {
            const parsed = JSON.parse(jsonBody) as {
              '@context': string;
              '@graph': Array<Record<string, unknown>>;
            };
            const appNode = parsed['@graph'].find((n) => n['@type'] === 'SoftwareApplication');
            if (appNode) {
              appNode.url = `${siteUrl}/`;
            }
            if (!parsed['@graph'].some((n) => n['@type'] === 'WebSite')) {
              parsed['@graph'].push({
                '@type': 'WebSite',
                name: 'WatchmanAI',
                url: `${siteUrl}/`,
              });
            }
            return `<script type="application/ld+json">\n${JSON.stringify(parsed, null, 2)}\n    </script>`;
          },
        );
      }

      if (tags.length > 0) {
        next = next.replace('</head>', `${tags.join('\n')}\n  </head>`);
      }
      return next;
    },
    closeBundle() {
      if (!siteUrl) return;
      const resolvedOut = path.resolve(process.cwd(), outDir);
      const lastmod = new Date().toISOString().slice(0, 10);
      const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>${escapeAttr(`${siteUrl}/`)}</loc>
    <lastmod>${lastmod}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
</urlset>
`;
      const robotsTxt = `User-agent: *
Allow: /

Sitemap: ${siteUrl}/sitemap.xml

# Machine-readable project context for search and AI crawlers
# See /llms.txt and /.well-known/product-facts.json
`;
      fs.mkdirSync(resolvedOut, { recursive: true });
      fs.writeFileSync(path.join(resolvedOut, 'sitemap.xml'), sitemapXml, 'utf8');
      fs.writeFileSync(path.join(resolvedOut, 'robots.txt'), robotsTxt, 'utf8');
    },
  };
}

export default defineConfig(({ mode }) => ({
  plugins: [react(), watchmanSeoPlugin(mode)],
  css: {
    modules: {
      localsConvention: 'camelCaseOnly',
    },
  },
  build: {
    target: 'es2022',
    sourcemap: false,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/three')) return 'vendor-three';
          if (id.includes('node_modules/ogl')) return 'vendor-ogl';
          if (id.includes('node_modules/lottie-web')) return 'vendor-lottie';
          if (id.includes('node_modules/gsap') || id.includes('node_modules/lenis')) {
            return 'vendor-gsap';
          }
          if (id.includes('node_modules/motion')) return 'vendor-motion';
          return undefined;
        },
      },
    },
  },
}));
