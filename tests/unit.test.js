import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { validatePublicUrl, isPrivateOrReservedIp } from '../src/engine/ssrf.js';
import { analyzeRobotsTxt, buildSafeRobotsTxt, evaluateBotPath, parseRobotsTxt } from '../src/engine/robotsAnalyzer.js';
import { analyzeLlmsManifests } from '../src/engine/llmsAnalyzer.js';
import { analyzeSchemaGraph } from '../src/engine/schemaAnalyzer.js';
import { computeVisibilityScore, computeProjectedScoreAfterFixKit, estimateRevenueAtRisk } from '../src/engine/scoringEngine.js';
import { parseHtmlDocument, decodeHtmlEntities, detectTechStack } from '../src/engine/htmlParser.js';
import { buildZipBuffer } from '../src/engine/zipBuilder.js';
import { verifyWebhookSignature } from '../src/billing/webhooks.js';
import { buildHostedCheckoutUrl } from '../src/billing/checkoutUrl.js';
import { generateFixKit } from '../src/engine/fixGenerator.js';

test('SSRF blocks loopback, metadata, private IPs, file://, and credentials', async () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('10.0.0.5'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.1'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);

  await assert.rejects(() => validatePublicUrl('http://127.0.0.1:8080'), /blocked/i);
  await assert.rejects(() => validatePublicUrl('http://169.254.169.254/latest/meta-data/'), /blocked/i);
  await assert.rejects(() => validatePublicUrl('http://localhost:3000'), /blocked/i);
  await assert.rejects(() => validatePublicUrl('file:///etc/passwd'), /only http/i);
  await assert.rejects(() => validatePublicUrl('https://user:pass@example.com'), /credentials/i);
});

test('robotsAnalyzer evaluates 8 AI bots with longest-match precedence', () => {
  const txt = `
    User-agent: OAI-SearchBot
    Allow: /

    User-agent: GPTBot
    Disallow: /

    User-agent: *
    Disallow: /private
    Allow: /
    Sitemap: https://example.com/sitemap.xml
  `;
  const out = analyzeRobotsTxt({ ok: true, status: 200, body: txt });
  assert.equal(out.matrix.length, 8);
  const oai = out.matrix.find((b) => b.bot === 'OAI-SearchBot');
  const gpt = out.matrix.find((b) => b.bot === 'GPTBot');
  const perp = out.matrix.find((b) => b.bot === 'PerplexityBot');
  assert.equal(oai.allowed, true);
  assert.equal(gpt.allowed, false);
  assert.equal(perp.allowed, true);
  assert.equal(out.blockedSearchBots.length, 0);
  assert.equal(out.sitemaps[0], 'https://example.com/sitemap.xml');
});

test('llmsAnalyzer scores spec elements and flags bloat > 4000 tokens', () => {
  const goodLlms = `# Acme\n> Summary line.\n\n## Docs\n- [Guide](https://acme.test/docs): Intro\n- [API](https://acme.test/api): Ref\n- [Pricing](https://acme.test/pricing): Plans\n\n## Legal\n- [Terms](https://acme.test/terms): Terms`;
  const res = analyzeLlmsManifests(
    { ok: true, body: goodLlms },
    { ok: true, body: 'Full text' },
    { ok: true, body: '{"name":"Acme","url":"https://acme.test"}' }
  );
  assert.equal(res.llmsSpecScore, 100);
  assert.equal(res.bloatWarning, false);
  assert.equal(res.agentJsonValid, true);

  const huge = `# Acme\n` + 'token '.repeat(5000);
  const resBloat = analyzeLlmsManifests({ ok: true, body: huge }, { ok: false, body: '' }, { ok: false, body: '' });
  assert.equal(resBloat.bloatWarning, true);
});

test('schemaAnalyzer catches JSON-LD syntax errors and evaluates @id linking', () => {
  const bad = '{ "@context": "https://schema.org", "@type": "Organization", }';
  const good = JSON.stringify({
    '@context': 'https://schema.org',
    '@graph': [
      { '@type': 'Organization', '@id': 'https://x.test/#org', name: 'X', sameAs: ['https://x.com/x'] },
      {
        '@type': 'WebSite',
        '@id': 'https://x.test/#site',
        publisher: { '@id': 'https://x.test/#org' },
      },
      {
        '@type': 'FAQPage',
        mainEntity: [{ '@type': 'Question', name: 'Q', acceptedAnswer: { '@type': 'Answer', text: 'A' } }],
      },
    ],
  });
  const parsed = analyzeSchemaGraph([bad, good]);
  assert.equal(parsed.parseErrors.length, 1);
  assert.equal(parsed.validBlocksCount, 1);
  assert.equal(parsed.hasOrganization, true);
  assert.equal(parsed.hasGraphLinking, true);
  assert.equal(parsed.hasFaqItems, true);
  assert.equal(parsed.hasSameAs, true);
});

test('zipBuilder produces valid PKZIP headers and round-trips compressed payload', () => {
  const files = {
    'llms.txt': '# Demo\n> Works great\n',
    'robots.txt': 'User-agent: *\nAllow: /\n',
  };
  const zip = buildZipBuffer(files);
  assert.equal(zip.readUInt32LE(0), 0x04034b50); // Local header signature
  // Extract first entry and inflate
  const fnameLen = zip.readUInt16LE(26);
  const extraLen = zip.readUInt16LE(28);
  const compSize = zip.readUInt32LE(18);
  const dataStart = 30 + fnameLen + extraLen;
  const inflated = zlib.inflateRawSync(zip.subarray(dataStart, dataStart + compSize)).toString('utf8');
  assert.equal(inflated, files['llms.txt']);
});

test('verifyWebhookSignature validates HMAC-SHA256 for LemonSqueezy, Stripe, and Sandbox', () => {
  const secret = 'test_secret_123';
  const raw = Buffer.from(JSON.stringify({ event_id: 'evt_1', plan: 'pro' }), 'utf8');
  const hexSig = crypto.createHmac('sha256', secret).update(raw).digest('hex');

  assert.equal(
    verifyWebhookSignature({
      provider: 'lemonsqueezy',
      rawBody: raw,
      headers: { 'x-signature': hexSig },
      secret,
      sandboxMode: false,
    }).ok,
    true
  );

  assert.equal(
    verifyWebhookSignature({
      provider: 'lemonsqueezy',
      rawBody: raw,
      headers: { 'x-signature': 'deadbeef' },
      secret,
      sandboxMode: false,
    }).ok,
    false
  );

  const ts = '1700000000';
  const stripeSig = crypto.createHmac('sha256', secret).update(`${ts}.${raw.toString('utf8')}`).digest('hex');
  assert.equal(
    verifyWebhookSignature({
      provider: 'stripe',
      rawBody: raw,
      headers: { 'stripe-signature': `t=${ts},v1=${stripeSig}` },
      secret,
      sandboxMode: false,
    }).ok,
    true
  );

  assert.equal(
    verifyWebhookSignature({
      provider: 'sandbox',
      rawBody: raw,
      headers: { 'x-citegrid-sandbox-signature': hexSig },
      secret,
      sandboxMode: false,
    }).ok,
    false
  );
});

test('scoringEngine + revenue calculator produce deterministic math', () => {
  const doc = parseHtmlDocument('<html><body><div id="root"></div></body></html>', 'https://spa.test/');
  const robots = analyzeRobotsTxt({ ok: true, status: 200, body: 'User-agent: *\nDisallow: /' });
  const llms = analyzeLlmsManifests({ ok: false }, { ok: false }, { ok: false });
  const schema = analyzeSchemaGraph([]);
  const res = computeVisibilityScore({ htmlDoc: doc, robots, llms, schema });
  assert.ok(res.overallScore < 20);
  assert.equal(res.grade, 'F');

  const rev = estimateRevenueAtRisk({ monthlyTraffic: 10000, conversionRate: 2, avgValue: 100, score: 50, scenario: 'base' });
  assert.equal(rev.baselineMonthlyRevenue, 20000);
  assert.equal(rev.monthlyAtRisk, 2200); // 20000 * 0.22 * 0.50
});

test('v4.0 decoders, stack detection, X-Robots-Tag, projection, and checkout URL metadata', () => {
  assert.equal(decodeHtmlEntities('This week&#x27;s deals &mdash; 50% off'), "This week's deals — 50% off");
  assert.equal(detectTechStack('<script id="__NEXT_DATA__"></script>', {}), 'Next.js');
  assert.equal(detectTechStack('<script>window.Shopify={}</script>', {}), 'Shopify');

  const html = '<html><head><title>Acme Cloud</title><meta name="description" content="Cloud monitoring for engineering teams."></head><body><main><h1>Acme</h1><p>' + 'Fast telemetry '.repeat(30) + '</p></main></body></html>';
  const doc = parseHtmlDocument(html, 'https://acme.test/', { 'x-powered-by': 'Next.js' });
  const robots = analyzeRobotsTxt({ ok: true, status: 200, body: 'User-agent: *\nAllow: /' });
  const llms = analyzeLlmsManifests({ ok: false }, { ok: false }, { ok: false });
  const schema = analyzeSchemaGraph([]);

  const blocked = computeVisibilityScore({ htmlDoc: doc, robots, llms, schema, xRobotsTag: 'noindex, noai' });
  assert.ok(blocked.findings.some((f) => f.code === 'X_ROBOTS_TAG_NOINDEX'));

  const fixKit = generateFixKit({ domain: 'acme.test', targetUrl: 'https://acme.test/', htmlDoc: doc, robots, schema });
  const proj = computeProjectedScoreAfterFixKit({ currentScore: blocked.overallScore, htmlDoc: doc, fixKit, sitemap: { exists: true, urlCount: 5, latestLastmod: '2026-12-01' } });
  assert.ok(proj.projectedScore > blocked.overallScore);

  const lsUrl = buildHostedCheckoutUrl({
    provider: 'lemonsqueezy',
    baseUrl: 'https://store.lemonsqueezy.com/checkout/buy/abc',
    workspaceId: 'ws_123',
    email: 'a@b.com',
    plan: 'pro',
    billingCycle: 'yearly',
    appUrl: 'https://citegrid.dev',
  });
  assert.ok(lsUrl.includes('ws_123'));
  assert.ok(lsUrl.includes('https%3A%2F%2Fcitegrid.dev%2Factivate'));
});

const SEARCH_BOTS = ['OAI-SearchBot', 'Claude-SearchBot', 'PerplexityBot'];
const robotsOf = (body) => analyzeRobotsTxt({ ok: true, status: 200, body });

test('robots.txt fix keeps existing Disallow rules and never re-opens private paths (RFC 9309)', () => {
  const open = 'User-Agent: *\nAllow: /\nDisallow: /api/\nDisallow: /go/ # affiliate redirects\n\nSitemap: https://a.test/map.xml';
  assert.equal(buildSafeRobotsTxt({ existing: open, sitemapUrl: 'https://a.test/sitemap.xml' }).trim(), open);

  const cases = [
    'User-agent: *\nDisallow: /\nDisallow: /api/',
    '# keep\nUser-agent: OAI-SearchBot\nUser-agent: PerplexityBot\nUser-agent: Claude-SearchBot\nCrawl-delay: 5\nDisallow: /\nDisallow: /api/\n\nUser-agent: *\nDisallow: /api/',
    'User-agent: GPTBot\nUser-agent: OAI-SearchBot\nDisallow: /*\nDisallow: /api/\n\nUser-agent: *\nDisallow: /api/',
  ];
  for (const existing of cases) {
    const fixed = parseRobotsTxt(buildSafeRobotsTxt({ existing }));
    for (const bot of SEARCH_BOTS) {
      assert.equal(evaluateBotPath(fixed, bot, '/').allowed, true, `${bot} root in ${existing}`);
      assert.equal(evaluateBotPath(fixed, bot, '/api/users').allowed, false, `${bot} /api/ in ${existing}`);
    }
  }
  const mixed = parseRobotsTxt(buildSafeRobotsTxt({ existing: cases[2] }));
  assert.equal(evaluateBotPath(mixed, 'GPTBot', '/').allowed, false, 'the site owner still blocks GPTBot');

  const training = parseRobotsTxt(buildSafeRobotsTxt({ existing: open, blockTraining: true }));
  assert.equal(evaluateBotPath(training, 'CCBot', '/').allowed, false);
  assert.equal(evaluateBotPath(training, 'OAI-SearchBot', '/').allowed, true);
  assert.equal(evaluateBotPath(training, 'OAI-SearchBot', '/go/x').allowed, false);

  assert.equal(robotsOf('<!doctype html><html></html>').exists, false, 'an HTML shell is not a robots.txt');
});

test('allow through "*" scores the same as named groups; agent.json is a bonus, not a penalty', () => {
  const htmlDoc = parseHtmlDocument('<html><body><h1>Acme</h1></body></html>', 'https://acme.test/');
  const schema = analyzeSchemaGraph([]);
  const llmsBody = '# Acme\n> Summary.\n## A\n- [a](https://a.test/a): a\n- [b](https://a.test/b): b\n## B\n- [c](https://a.test/c): c';
  const score = (robotsBody, agentBody) =>
    computeVisibilityScore({
      htmlDoc,
      schema,
      robots: robotsOf(robotsBody),
      llms: analyzeLlmsManifests({ ok: true, body: llmsBody }, { ok: true, body: '# Full' }, { ok: Boolean(agentBody), body: agentBody || '' }),
    });
  const viaStar = score('User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: https://a.test/s.xml');
  const named = score(`${SEARCH_BOTS.map((b) => `User-agent: ${b}`).join('\n')}\nAllow: /\nSitemap: https://a.test/s.xml`, '{"name":"Acme"}');
  assert.equal(viaStar.pillars.crawler_governance.score, 100);
  assert.equal(named.pillars.crawler_governance.score, 100);
  assert.equal(viaStar.pillars.discovery_manifests.score, 100);
  assert.equal(named.pillars.discovery_manifests.score, 100);
  assert.ok(!viaStar.findings.some((f) => /agent\.json/.test(f.title)));
  assert.match(viaStar.scoreNote, /not an official Google/);
});

test('footer legal and FAQ links are found after 80+ links, and FAQ findings name the page scope', () => {
  const many = Array.from({ length: 150 }, (_, i) => `<a href="/game/${i}">Game ${i}</a>`).join('');
  const html = `<html><head><title>Store</title></head><body><nav><a href="/deals">Deals</a></nav>${many}<footer><a href="/en/legal/privacy">Data</a><a href="/en/legal/faq">Help</a></footer></body></html>`;
  const htmlDoc = parseHtmlDocument(html, 'https://store.test/');
  assert.equal(htmlDoc.linkCount, 153);
  assert.equal(htmlDoc.internalLinks.length, 30);
  assert.equal(htmlDoc.hasPrivacyOrLegal, true);
  assert.deepEqual(htmlDoc.faqLinks.map((l) => l.path), ['/en/legal/faq']);

  const robots = robotsOf('User-agent: *\nDisallow: /api/');
  const llms = analyzeLlmsManifests({ ok: false }, { ok: false }, { ok: false });
  const schema = analyzeSchemaGraph([]);
  const res = computeVisibilityScore({ htmlDoc, robots, llms, schema });
  const missing = res.findings.find((f) => f.code === 'JSONLD_MISSING');
  assert.match(missing.technicalDetail, /\/en\/legal\/faq page was not part of this check/);

  const kit = generateFixKit({ domain: 'store.test', targetUrl: 'https://store.test/', htmlDoc, robots, llms, schema });
  assert.match(kit.files['robots.txt'], /Disallow: \/api\//);
  assert.doesNotMatch(kit.files['schema-graph.jsonld'], /FAQPage/);
  assert.doesNotMatch(kit.files['DEVELOPER-HANDOFF.md'], /90\+/);
  assert.match(kit.files['DEVELOPER-HANDOFF.md'], /not an official Google/);
  const unread = generateFixKit({ domain: 'store.test', targetUrl: 'https://store.test/', htmlDoc, robots: analyzeRobotsTxt({ ok: false, status: 0, body: '' }), llms, schema });
  assert.match(unread.files['DEVELOPER-HANDOFF.md'], /Do not overwrite your live/);
});
