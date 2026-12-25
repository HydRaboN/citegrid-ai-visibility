/**
 * RFC 9309 compliant robots.txt parser across 8 major AI Search and AI Training crawlers.
 */

export const AI_BOTS = [
  { name: 'OAI-SearchBot', role: 'search', owner: 'OpenAI ChatGPT Search', critical: true },
  { name: 'Claude-SearchBot', role: 'search', owner: 'Anthropic Claude Search', critical: true },
  { name: 'PerplexityBot', role: 'search', owner: 'Perplexity Answer Engine', critical: true },
  { name: 'Google-Extended', role: 'grounding', owner: 'Google Gemini Grounding', critical: false },
  { name: 'GPTBot', role: 'training', owner: 'OpenAI Model Training', critical: false },
  { name: 'ClaudeBot', role: 'training', owner: 'Anthropic Model Training', critical: false },
  { name: 'Applebot-Extended', role: 'training', owner: 'Apple Intelligence Training', critical: false },
  { name: 'CCBot', role: 'training', owner: 'Common Crawl Dataset', critical: false },
];

function patternToRegex(pattern) {
  let pat = pattern.trim();
  const anchoredEnd = pat.endsWith('$');
  if (anchoredEnd) pat = pat.slice(0, -1);
  const escaped = pat.replace(/[.+?^{}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}${anchoredEnd ? '$' : ''}`);
}

/**
 * Parses robots.txt into user-agent rule groups.
 */
export function parseRobotsTxt(content = '') {
  const lines = String(content || '').split(/\r?\n/);
  const groups = [];
  let currentAgents = [];
  let currentRules = [];
  let sawRuleInGroup = false;
  const sitemaps = [];

  for (const rawLine of lines) {
    const clean = rawLine.replace(/#.*$/, '').trim();
    if (!clean) continue;
    const colon = clean.indexOf(':');
    if (colon === -1) continue;
    const field = clean.slice(0, colon).trim().toLowerCase();
    const value = clean.slice(colon + 1).trim();

    if (field === 'sitemap' && value) {
      sitemaps.push(value);
      continue;
    }

    if (field === 'user-agent') {
      if (sawRuleInGroup && currentAgents.length > 0) {
        groups.push({ agents: currentAgents, rules: currentRules });
        currentAgents = [];
        currentRules = [];
        sawRuleInGroup = false;
      }
      if (value) currentAgents.push(value.toLowerCase());
      continue;
    }

    if (field === 'allow' || field === 'disallow') {
      sawRuleInGroup = true;
      currentRules.push({ type: field, path: value });
    }
  }

  if (currentAgents.length > 0) {
    groups.push({ agents: currentAgents, rules: currentRules });
  }

  return { groups, sitemaps };
}

/**
 * Evaluates whether a bot is allowed to crawl a given path using longest-match precedence.
 */
export function evaluateBotPath(parsed, botName, targetPath = '/') {
  const bot = botName.toLowerCase();
  const specificGroups = parsed.groups.filter((g) => g.agents.includes(bot));
  const wildcardGroups = parsed.groups.filter((g) => g.agents.includes('*'));
  const activeGroups = specificGroups.length > 0 ? specificGroups : wildcardGroups;

  if (activeGroups.length === 0) {
    return { allowed: true, matchedRule: 'Implicit Allow (no matching rule)', viaWildcard: false };
  }

  let bestMatch = null;
  for (const grp of activeGroups) {
    for (const rule of grp.rules) {
      if (rule.type === 'disallow' && rule.path === '') {
        // RFC 9309: empty Disallow means allow all (0 length)
        continue;
      }
      const rx = patternToRegex(rule.path);
      if (rx.test(targetPath)) {
        const specificity = rule.path.length;
        if (
          !bestMatch ||
          specificity > bestMatch.specificity ||
          (specificity === bestMatch.specificity && rule.type === 'allow')
        ) {
          bestMatch = {
            allowed: rule.type === 'allow',
            specificity,
            matchedRule: `${rule.type === 'allow' ? 'Allow' : 'Disallow'}: ${rule.path}`,
            viaWildcard: specificGroups.length === 0,
          };
        }
      }
    }
  }

  if (!bestMatch) {
    return {
      allowed: true,
      matchedRule: 'Default Allow',
      viaWildcard: specificGroups.length === 0,
    };
  }

  return {
    allowed: bestMatch.allowed,
    matchedRule: bestMatch.matchedRule,
    viaWildcard: bestMatch.viaWildcard,
  };
}

function isRootBlock(rule) {
  return rule.type === 'disallow' && rule.path !== '' && patternToRegex(rule.path).test('/');
}

/**
 * Builds a deployable robots.txt on top of the site's current one.
 *
 * RFC 9309: a crawler that finds a group with its own name ignores the "*" group completely.
 * Adding a bare "User-agent: OAI-SearchBot / Allow: /" group would therefore cancel existing
 * "*" rules such as "Disallow: /api/" for that bot. So:
 * - a robots.txt that already lets the AI search bots in is returned with its rules untouched,
 * - a blocked bot gets its own group that repeats every existing rule except the root block.
 */
export function buildSafeRobotsTxt({ existing = '', sitemapUrl = '', blockTraining = false } = {}) {
  const body = String(existing || '').replace(/^\uFEFF/, '').trim();
  const parsed = parseRobotsTxt(body);
  const out = [];

  if (parsed.groups.length === 0) {
    out.push(
      [
        '# One shared group: rules you add below later apply to every crawler, AI search bots included.',
        ...AI_BOTS.filter((b) => b.role !== 'training').map((b) => `User-agent: ${b.name}`),
        'User-agent: *',
        'Allow: /',
      ].join('\n')
    );
    if (body) out.unshift(body);
  } else {
    const blocked = AI_BOTS.filter((b) => b.role === 'search' && !evaluateBotPath(parsed, b.name, '/').allowed);
    const blockedKeys = new Set(blocked.map((b) => b.name.toLowerCase()));

    // Same effective rules -> one shared group, so the file stays short.
    const byRules = new Map();
    for (const bot of blocked) {
      const own = parsed.groups.filter((g) => g.agents.includes(bot.name.toLowerCase()));
      const active = own.length > 0 ? own : parsed.groups.filter((g) => g.agents.includes('*'));
      const kept = active.flatMap((g) => g.rules).filter((r) => r.path !== '' && r.path !== '/' && !isRootBlock(r));
      const rules = [...new Set(['Allow: /', ...kept.map((r) => `${r.type === 'allow' ? 'Allow' : 'Disallow'}: ${r.path}`)])].join('\n');
      byRules.set(rules, [...(byRules.get(rules) || []), bot.name]);
    }

    out.push(blocked.length > 0 ? dropAgentsFromGroups(body, blockedKeys) : body);
    for (const [rules, names] of byRules) {
      out.push(
        `# Opens AI search bots that were blocked; your other rules are repeated because a named group replaces "*" (RFC 9309).\n${names
          .map((n) => `User-agent: ${n}`)
          .join('\n')}\n${rules}`
      );
    }
  }

  if (blockTraining) {
    const named = new Set(parsed.groups.flatMap((g) => g.agents));
    const training = AI_BOTS.filter((b) => b.role === 'training' && !named.has(b.name.toLowerCase()));
    if (training.length > 0) {
      out.push(`# Keeps model-training crawlers out; AI search bots are not affected.\n${training.map((b) => `User-agent: ${b.name}`).join('\n')}\nDisallow: /`);
    }
  }

  if (parsed.sitemaps.length === 0 && sitemapUrl) out.push(`Sitemap: ${sitemapUrl}`);
  return `${out.filter(Boolean).join('\n\n')}\n`;
}

/**
 * Removes the given user-agents from their groups, line by line, so comments and unknown
 * directives survive. A group left without any agent loses its rules too.
 */
function dropAgentsFromGroups(body, agentKeys) {
  const groups = [{ agents: 0, removed: 0, lines: [], sawRule: false }];
  for (const line of body.split(/\r?\n/)) {
    const clean = line.replace(/#.*$/, '').trim();
    const field = clean.includes(':') ? clean.slice(0, clean.indexOf(':')).trim().toLowerCase() : '';
    const value = clean.slice(clean.indexOf(':') + 1).trim().toLowerCase();
    let group = groups[groups.length - 1];
    if (field === 'user-agent') {
      if (group.sawRule) {
        group = { agents: 0, removed: 0, lines: [], sawRule: false };
        groups.push(group);
      }
      group.agents++;
      const drop = agentKeys.has(value);
      if (drop) group.removed++;
      group.lines.push({ line, kind: drop ? 'dropped' : 'agent' });
      continue;
    }
    if (field === 'allow' || field === 'disallow') group.sawRule = true;
    group.lines.push({ line, kind: field && field !== 'sitemap' ? 'rule' : 'other' });
  }
  return groups
    .flatMap((g) => {
      const emptied = g.agents > 0 && g.agents === g.removed;
      return g.lines.filter((l) => l.kind !== 'dropped' && !(emptied && l.kind === 'rule')).map((l) => l.line);
    })
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export function analyzeRobotsTxt(robotsFetchResult) {
  // Some single-page apps answer every path with their HTML shell; that is not a robots.txt.
  const body = robotsFetchResult?.ok ? String(robotsFetchResult.body || '') : '';
  const exists = body.trim().length > 0 && !/^\s*<(?:!doctype|html|head|\?xml)/i.test(body);
  const parsed = exists ? parseRobotsTxt(body) : { groups: [], sitemaps: [] };

  const matrix = AI_BOTS.map((bot) => {
    const evalRoot = evaluateBotPath(parsed, bot.name, '/');
    return {
      bot: bot.name,
      role: bot.role,
      owner: bot.owner,
      critical: bot.critical,
      allowed: evalRoot.allowed,
      matchedRule: exists ? evalRoot.matchedRule : 'robots.txt missing (implicit allow)',
      viaWildcard: evalRoot.viaWildcard,
    };
  });

  const blockedSearchBots = matrix.filter((m) => m.role === 'search' && !m.allowed);
  const blockedTrainingBots = matrix.filter((m) => m.role === 'training' && !m.allowed);
  const allowedSearchBots = matrix.filter((m) => m.role === 'search' && m.allowed);

  return {
    exists,
    status: robotsFetchResult?.status || 0,
    sitemaps: parsed.sitemaps,
    matrix,
    blockedSearchBots,
    blockedTrainingBots,
    allowedSearchBots,
    body: exists ? body : '',
  };
}
