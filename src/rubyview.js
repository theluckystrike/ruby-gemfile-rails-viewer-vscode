'use strict';
// Offline pure-JS parser and security hygiene auditor for Gemfile, Gemfile.lock, *.gemspec, .rubocop.yml and database.yml.

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower === 'gemfile.lock' || lower.endsWith('.lock') || (/^GEM\b/m.test(text) && /\bDEPENDENCIES\b/m.test(text))) {
    return 'Gemfile.lock';
  }
  if (lower.endsWith('.gemspec') || /Gem::Specification\.new/.test(text)) {
    return 'Gemspec';
  }
  if (lower.includes('rubocop') || /^\s*(AllCops|Security\/|Style\/|Metrics\/|Layout\/):/m.test(text)) {
    return 'RuboCop Config';
  }
  if (lower.includes('database.yml') || /^\s*adapter:\s*(postgresql|mysql2|sqlite3|trilogy|oracle)/m.test(text)) {
    return 'Rails database.yml';
  }
  return 'Gemfile';
}

function unquote(s) {
  if (!s) return '';
  const t = String(s).trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

function isEolRuby(ver) {
  const m = String(ver || '').match(/(\d+)\.(\d+)/);
  if (!m) return false;
  const maj = Number(m[1]);
  const min = Number(m[2]);
  return maj < 3 || (maj === 3 && min < 1);
}

function makeRow(ctx, { line, name, scope, kind, value, security, badge, raw, attrs = [], findings = [] }) {
  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const risk = errorCount > 0 ? `${errorCount} error(s)` : (warningCount > 0 ? `${warningCount} warning(s)` : 'clean');
  const row = {
    index: ctx.rows.length + 1,
    line,
    name,
    scope,
    kind,
    value,
    security,
    badge,
    risk,
    errorCount,
    warningCount,
    raw,
    attrs,
    findings,
  };
  ctx.rows.push(row);
  for (const f of findings) ctx.findings.push(f);
  return row;
}

function addHygiene(ctx, line, target, check, status, detail) {
  ctx.hygieneItems.push({ line, target, check, status, detail });
}

function parseGemfile(lines, ctx) {
  const groupStack = [];
  let sourceUrl = '';
  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // source 'https://rubygems.org'
    const srcM = trimmed.match(/^source\s+(['"])([^'"]+)\1/);
    if (srcM) {
      sourceUrl = srcM[2];
      const findings = [];
      if (/^http:\/\//i.test(sourceUrl)) {
        findings.push({
          severity: 'error',
          category: 'Transport Security',
          rule: 'ruby-insecure-source',
          line: lineNo,
          target: sourceUrl,
          message: `Gem source uses plain HTTP (${sourceUrl}); switch to https:// to prevent MITM gem tampering.`,
        });
        addHygiene(ctx, lineNo, sourceUrl, 'HTTPS source', 'error', 'Plain HTTP gem source');
      } else {
        addHygiene(ctx, lineNo, sourceUrl, 'HTTPS source', 'ok', 'Encrypted HTTPS source');
      }
      makeRow(ctx, {
        line: lineNo,
        name: sourceUrl,
        scope: 'root',
        kind: 'source',
        value: 'gem source',
        security: /^https:\/\//i.test(sourceUrl) ? 'HTTPS' : 'HTTP (insecure)',
        badge: 'source',
        raw: trimmed,
        attrs: [{ key: 'URL', value: sourceUrl }],
        findings,
      });
      continue;
    }

    // ruby '3.3.0'
    const rubyM = trimmed.match(/^ruby\s+(['"])([^'"]+)\1/);
    if (rubyM) {
      const ver = rubyM[2];
      const findings = [];
      if (isEolRuby(ver)) {
        findings.push({
          severity: 'warning',
          category: 'Runtime Lifecycle',
          rule: 'ruby-eol-version',
          line: lineNo,
          target: `ruby ${ver}`,
          message: `Ruby ${ver} is end-of-life; upgrade to Ruby 3.1+ for active security patches.`,
        });
        addHygiene(ctx, lineNo, `ruby ${ver}`, 'Ruby EOL check', 'warning', `Ruby ${ver} is EOL`);
      } else {
        addHygiene(ctx, lineNo, `ruby ${ver}`, 'Ruby EOL check', 'ok', `Supported Ruby ${ver}`);
      }
      ctx.railsItems.push({ line: lineNo, subject: 'ruby', kind: 'runtime', setting: ver, detail: 'Declared Ruby version' });
      makeRow(ctx, {
        line: lineNo,
        name: `ruby ${ver}`,
        scope: 'runtime',
        kind: 'runtime',
        value: ver,
        security: findings.length ? 'EOL runtime' : 'supported',
        badge: 'ruby',
        raw: trimmed,
        attrs: [{ key: 'Version', value: ver }],
        findings,
      });
      continue;
    }

    // group :development, :test do
    const grpM = trimmed.match(/^group\s+(.+?)\s+do\b/);
    if (grpM) {
      const groups = (grpM[1].match(/:[a-zA-Z0-9_]+|['"][^'"]+['"]/g) || []).map((g) => g.replace(/^:/, '').replace(/^['"]|['"]$/g, ''));
      groupStack.push(groups.length ? groups.join(', ') : 'group');
      continue;
    }
    if (trimmed === 'end' && groupStack.length > 0) {
      groupStack.pop();
      continue;
    }

    // gem 'rails', '~> 7.1.3', git: '...', branch: 'main'
    const gemM = trimmed.match(/^gem\s+(['"])([^'"]+)\1(.*)$/);
    if (gemM) {
      const gemName = gemM[2];
      const rest = gemM[3] || '';
      const scope = groupStack.length ? groupStack[groupStack.length - 1] : 'default';
      const inlineGroupM = rest.match(/groups?:\s*(\[[^\]]+\]|:[a-zA-Z0-9_]+|['"][^'"]+['"])/);
      const effectiveScope = inlineGroupM ? inlineGroupM[1].replace(/[\[\]:'"]/g, '').trim() : scope;

      // Extract version constraints (quoted strings before first key: value)
      const beforeOpts = rest.split(/\b[a-z_]+:\s|=>/)[0];
      const constraints = [];
      const qRe = /(['"])([^'"]+)\1/g;
      let qm;
      while ((qm = qRe.exec(beforeOpts)) !== null) {
        constraints.push(qm[2]);
      }

      const gitM = rest.match(/git:\s*(['"])([^'"]+)\1/);
      const branchM = rest.match(/branch:\s*(['"])([^'"]+)\1/);
      const tagM = rest.match(/tag:\s*(['"])([^'"]+)\1/);
      const refM = rest.match(/ref:\s*(['"])([^'"]+)\1/);
      const pathM = rest.match(/path:\s*(['"])([^'"]+)\1/);
      const requireM = rest.match(/require:\s*(false|['"][^'"]+['"])/);

      const versionStr = constraints.length ? constraints.join(', ') : (gitM ? `git:${branchM ? branchM[2] : (tagM ? tagM[2] : (refM ? refM[2] : 'HEAD'))}` : (pathM ? `path:${pathM[2]}` : 'unpinned'));
      const findings = [];

      if (gitM && /^http:\/\//i.test(gitM[2])) {
        findings.push({
          severity: 'error',
          category: 'Transport Security',
          rule: 'ruby-insecure-git',
          line: lineNo,
          target: gemName,
          message: `Gem "${gemName}" uses insecure HTTP git URL (${gitM[2]}).`,
        });
        addHygiene(ctx, lineNo, gemName, 'Git URL transport', 'error', 'Plain HTTP git URL');
      }
      if (gitM && branchM && !tagM && !refM) {
        findings.push({
          severity: 'warning',
          category: 'Supply Chain',
          rule: 'ruby-floating-git-branch',
          line: lineNo,
          target: gemName,
          message: `Gem "${gemName}" tracks floating git branch "${branchM[2]}" without a pinned ref or tag.`,
        });
        addHygiene(ctx, lineNo, gemName, 'Git ref pinning', 'warning', `Floating branch ${branchM[2]}`);
      }
      if (!constraints.length && !gitM && !pathM) {
        findings.push({
          severity: 'warning',
          category: 'Version Pinning',
          rule: 'ruby-unpinned-gem',
          line: lineNo,
          target: gemName,
          message: `Gem "${gemName}" has no version constraint; pin with ~> to avoid breaking or risky upgrades.`,
        });
        addHygiene(ctx, lineNo, gemName, 'Version pinning', 'warning', 'No version constraint');
      }

      ctx.depItems.push({
        line: lineNo,
        source: effectiveScope,
        relation: gitM ? 'git' : (pathM ? 'path' : 'gem'),
        target: gemName,
        detail: versionStr,
      });

      const attrs = [
        { key: 'Gem', value: gemName },
        { key: 'Group', value: effectiveScope },
        { key: 'Constraint', value: versionStr },
      ];
      if (sourceUrl) attrs.push({ key: 'Source', value: sourceUrl });
      if (gitM) attrs.push({ key: 'Git URL', value: gitM[2] });
      if (pathM) attrs.push({ key: 'Local Path', value: pathM[2] });
      if (requireM) attrs.push({ key: 'Require', value: requireM[1] });

      makeRow(ctx, {
        line: lineNo,
        name: gemName,
        scope: effectiveScope,
        kind: 'gem',
        value: versionStr,
        security: findings.length ? (findings.some((f) => f.severity === 'error') ? 'insecure' : 'unpinned') : 'pinned',
        badge: gitM ? 'git' : (pathM ? 'path' : 'gem'),
        raw: trimmed,
        attrs,
        findings,
      });
    }
  }
}

function parseGemfileLock(lines, ctx) {
  let section = '';
  let currentSpec = null;
  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed) continue;

    if (/^(GEM|GIT|PATH|PLATFORMS|DEPENDENCIES|RUBY VERSION|BUNDLED WITH|CHECKSUMS)$/.test(trimmed)) {
      section = trimmed;
      currentSpec = null;
      continue;
    }

    if (section === 'GEM' || section === 'GIT') {
      const remM = trimmed.match(/^remote:\s*(.+)$/);
      if (remM) {
        const url = remM[1].trim();
        const findings = [];
        if (/^http:\/\//i.test(url)) {
          findings.push({
            severity: 'error',
            category: 'Transport Security',
            rule: 'ruby-lock-http-remote',
            line: lineNo,
            target: url,
            message: `Lockfile remote uses plain HTTP (${url}).`,
          });
          addHygiene(ctx, lineNo, url, 'Lockfile remote HTTPS', 'error', 'Plain HTTP remote');
        }
        makeRow(ctx, {
          line: lineNo,
          name: url,
          scope: section,
          kind: 'source',
          value: 'lockfile remote',
          security: findings.length ? 'HTTP (insecure)' : 'HTTPS',
          badge: 'remote',
          raw: trimmed,
          attrs: [{ key: 'Remote', value: url }, { key: 'Section', value: section }],
          findings,
        });
        continue;
      }
      if (/^    ([a-zA-Z0-9._-]+)\s+\(([^)]+)\)/.test(raw)) {
        const m = raw.match(/^    ([a-zA-Z0-9._-]+)\s+\(([^)]+)\)/);
        currentSpec = m[1];
        const ver = m[2];
        makeRow(ctx, {
          line: lineNo,
          name: currentSpec,
          scope: `${section} spec`,
          kind: 'gem',
          value: ver,
          security: 'locked',
          badge: 'locked',
          raw: trimmed,
          attrs: [{ key: 'Gem', value: currentSpec }, { key: 'Locked Version', value: ver }],
          findings: [],
        });
      } else if (currentSpec && /^      ([a-zA-Z0-9._-]+)(?:\s+\(([^)]+)\))?/.test(raw)) {
        const dm = raw.match(/^      ([a-zA-Z0-9._-]+)(?:\s+\(([^)]+)\))?/);
        ctx.depItems.push({
          line: lineNo,
          source: currentSpec,
          relation: 'depends_on',
          target: dm[1],
          detail: dm[2] || 'any',
        });
      }
    } else if (section === 'DEPENDENCIES') {
      const dm = trimmed.match(/^([a-zA-Z0-9._-]+)(?:\s+\(([^)]+)\))?(!?)$/);
      if (dm) {
        ctx.depItems.push({
          line: lineNo,
          source: 'Gemfile',
          relation: dm[3] ? 'pinned_source' : 'direct',
          target: dm[1],
          detail: dm[2] || 'resolved',
        });
      }
    } else if (section === 'RUBY VERSION' || section === 'BUNDLED WITH' || section === 'PLATFORMS') {
      const findings = [];
      if (section === 'RUBY VERSION' && isEolRuby(trimmed)) {
        findings.push({
          severity: 'warning',
          category: 'Runtime Lifecycle',
          rule: 'ruby-eol-version',
          line: lineNo,
          target: trimmed,
          message: `Locked Ruby runtime (${trimmed}) is end-of-life.`,
        });
        addHygiene(ctx, lineNo, trimmed, 'Locked Ruby EOL', 'warning', 'EOL Ruby version');
      }
      ctx.railsItems.push({ line: lineNo, subject: section, kind: 'lockfile', setting: trimmed, detail: `Lockfile ${section}` });
      makeRow(ctx, {
        line: lineNo,
        name: `${section}: ${trimmed}`,
        scope: section,
        kind: 'runtime',
        value: trimmed,
        security: findings.length ? 'EOL runtime' : 'locked',
        badge: section.toLowerCase(),
        raw: trimmed,
        attrs: [{ key: 'Section', value: section }, { key: 'Value', value: trimmed }],
        findings,
      });
    }
  }
}

function parseGemspec(lines, ctx) {
  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const depM = trimmed.match(/add_(runtime_|development_)?dependency\s+(['"])([^'"]+)\2(.*)$/);
    if (depM) {
      const depKind = depM[1] ? depM[1].replace(/_$/, '') : 'runtime';
      const name = depM[3];
      const rest = depM[4] || '';
      const constraints = [];
      const qRe = /(['"])([^'"]+)\1/g;
      let qm;
      while ((qm = qRe.exec(rest)) !== null) constraints.push(qm[2]);
      const ver = constraints.length ? constraints.join(', ') : 'unpinned';
      const findings = [];
      if (!constraints.length) {
        findings.push({
          severity: 'warning',
          category: 'Version Pinning',
          rule: 'ruby-unpinned-gemspec-dep',
          line: lineNo,
          target: name,
          message: `Gemspec ${depKind} dependency "${name}" has no version constraint.`,
        });
        addHygiene(ctx, lineNo, name, 'Gemspec pinning', 'warning', 'No version constraint');
      }
      ctx.depItems.push({ line: lineNo, source: depKind, relation: 'dependency', target: name, detail: ver });
      makeRow(ctx, {
        line: lineNo,
        name,
        scope: depKind,
        kind: 'gem',
        value: ver,
        security: findings.length ? 'unpinned' : 'pinned',
        badge: depKind,
        raw: trimmed,
        attrs: [{ key: 'Dependency', value: name }, { key: 'Type', value: depKind }, { key: 'Constraint', value: ver }],
        findings,
      });
      continue;
    }

    const fieldM = trimmed.match(/^\w+\.(name|version|required_ruby_version|license|homepage)\s*=\s*(.+)$/);
    if (fieldM) {
      const key = fieldM[1];
      const val = unquote(fieldM[2]);
      ctx.railsItems.push({ line: lineNo, subject: key, kind: 'gemspec', setting: val, detail: 'Gemspec metadata' });
      makeRow(ctx, {
        line: lineNo,
        name: key,
        scope: 'gemspec',
        kind: 'runtime',
        value: val,
        security: 'metadata',
        badge: 'spec',
        raw: trimmed,
        attrs: [{ key: 'Field', value: key }, { key: 'Value', value: val }],
        findings: [],
      });
    }
  }
}

function parseRubocop(lines, ctx) {
  let currentCop = null;
  let currentLine = 1;
  let currentAttrs = [];
  let currentRaw = [];

  function flushCop() {
    if (!currentCop) return;
    const enabledAttr = currentAttrs.find((a) => a.key === 'Enabled');
    const enabledVal = enabledAttr ? enabledAttr.value : 'default';
    const isSecurity = /^Security\//i.test(currentCop);
    const findings = [];
    if (isSecurity && /^false$/i.test(enabledVal)) {
      findings.push({
        severity: 'error',
        category: 'Static Analysis',
        rule: 'rubocop-security-disabled',
        line: currentLine,
        target: currentCop,
        message: `RuboCop security cop "${currentCop}" is disabled (Enabled: false).`,
      });
      addHygiene(ctx, currentLine, currentCop, 'Security cop enabled', 'error', 'Disabled security cop');
    } else if (isSecurity) {
      addHygiene(ctx, currentLine, currentCop, 'Security cop enabled', 'ok', 'Security cop active');
    }
    ctx.railsItems.push({
      line: currentLine,
      subject: currentCop,
      kind: isSecurity ? 'security-cop' : 'rubocop',
      setting: `Enabled: ${enabledVal}`,
      detail: currentAttrs.map((a) => `${a.key}=${a.value}`).join(', ') || 'configured',
    });
    makeRow(ctx, {
      line: currentLine,
      name: currentCop,
      scope: currentCop.includes('/') ? currentCop.split('/')[0] : 'AllCops',
      kind: 'rubocop',
      value: `Enabled: ${enabledVal}`,
      security: findings.length ? 'disabled security' : 'active',
      badge: isSecurity ? 'security' : 'cop',
      raw: currentRaw.join('\n'),
      attrs: currentAttrs.length ? currentAttrs : [{ key: 'Section', value: currentCop }],
      findings,
    });
    currentCop = null;
    currentAttrs = [];
    currentRaw = [];
  }

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!/^\s/.test(raw) && trimmed.endsWith(':')) {
      flushCop();
      currentCop = trimmed.slice(0, -1).trim();
      currentLine = lineNo;
      currentRaw = [raw];
    } else if (currentCop && /^\s+([A-Za-z0-9_]+):\s*(.+)$/.test(raw)) {
      const m = raw.match(/^\s+([A-Za-z0-9_]+):\s*(.+)$/);
      currentAttrs.push({ key: m[1], value: unquote(m[2]) });
      currentRaw.push(raw);
    } else if (!/^\s/.test(raw) && /^([A-Za-z0-9_]+):\s*(.+)$/.test(trimmed)) {
      flushCop();
      const m = trimmed.match(/^([A-Za-z0-9_]+):\s*(.+)$/);
      ctx.railsItems.push({ line: lineNo, subject: m[1], kind: 'rubocop', setting: unquote(m[2]), detail: 'Top-level RuboCop option' });
      makeRow(ctx, {
        line: lineNo,
        name: m[1],
        scope: 'root',
        kind: 'rubocop',
        value: unquote(m[2]),
        security: 'config',
        badge: 'option',
        raw: trimmed,
        attrs: [{ key: m[1], value: unquote(m[2]) }],
        findings: [],
      });
    }
  }
  flushCop();
}

function parseDatabaseYml(lines, ctx) {
  let currentEnv = null;
  let currentLine = 1;
  let currentAttrs = [];
  let currentRaw = [];

  function flushEnv() {
    if (!currentEnv) return;
    const adapter = (currentAttrs.find((a) => a.key === 'adapter') || {}).value || 'inherited';
    const host = (currentAttrs.find((a) => a.key === 'host') || {}).value || 'localhost';
    const pool = (currentAttrs.find((a) => a.key === 'pool') || {}).value || 'default';
    const passAttr = currentAttrs.find((a) => a.key === 'password');
    const sslAttr = currentAttrs.find((a) => a.key === 'sslmode');
    const findings = [];

    if (passAttr && passAttr.value && !/<%.*ENV/.test(passAttr.value) && !/^\$\{/.test(passAttr.value)) {
      findings.push({
        severity: 'error',
        category: 'Secret Hygiene',
        rule: 'rails-hardcoded-db-password',
        line: currentLine,
        target: currentEnv,
        message: `Environment "${currentEnv}" has a hardcoded database password; load it from ENV instead.`,
      });
      addHygiene(ctx, currentLine, currentEnv, 'DB password hygiene', 'error', 'Hardcoded password in database.yml');
    } else if (passAttr) {
      addHygiene(ctx, currentLine, currentEnv, 'DB password hygiene', 'ok', 'Loaded from ENV');
    }

    if (sslAttr && /^disable$/i.test(sslAttr.value)) {
      findings.push({
        severity: 'warning',
        category: 'Transport Security',
        rule: 'rails-db-ssl-disabled',
        line: currentLine,
        target: currentEnv,
        message: `Environment "${currentEnv}" sets sslmode: disable; require TLS for database connections.`,
      });
      addHygiene(ctx, currentLine, currentEnv, 'DB TLS mode', 'warning', 'sslmode: disable');
    }

    ctx.railsItems.push({
      line: currentLine,
      subject: currentEnv,
      kind: 'database',
      setting: `${adapter} (pool: ${pool})`,
      detail: `host=${host}${sslAttr ? `, sslmode=${sslAttr.value}` : ''}`,
    });
    makeRow(ctx, {
      line: currentLine,
      name: currentEnv,
      scope: 'database.yml',
      kind: 'database',
      value: `${adapter} · host ${host}`,
      security: findings.length ? (findings.some((f) => f.severity === 'error') ? 'hardcoded secret' : 'TLS disabled') : 'ok',
      badge: adapter,
      raw: currentRaw.join('\n'),
      attrs: currentAttrs.length ? currentAttrs : [{ key: 'Environment', value: currentEnv }],
      findings,
    });
    currentEnv = null;
    currentAttrs = [];
    currentRaw = [];
  }

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!/^\s/.test(raw) && /^([a-zA-Z0-9_-]+):\s*(&\w+)?$/.test(trimmed)) {
      flushEnv();
      currentEnv = trimmed.split(':')[0].trim();
      currentLine = lineNo;
      currentRaw = [raw];
    } else if (currentEnv && /^\s+([a-zA-Z0-9_<>]+):\s*(.+)$/.test(raw)) {
      const m = raw.match(/^\s+([a-zA-Z0-9_<>]+):\s*(.+)$/);
      currentAttrs.push({ key: m[1], value: unquote(m[2]) });
      currentRaw.push(raw);
    }
  }
  flushEnv();
}

function parseRubyConfig(buf, fileName = 'Gemfile') {
  const text = Buffer.isBuffer(buf) ? buf.toString('utf8') : String(buf || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);

  const ctx = {
    rows: [],
    depItems: [],
    railsItems: [],
    hygieneItems: [],
    findings: [],
  };

  if (format === 'Gemfile.lock') parseGemfileLock(lines, ctx);
  else if (format === 'Gemspec') parseGemspec(lines, ctx);
  else if (format === 'RuboCop Config') parseRubocop(lines, ctx);
  else if (format === 'Rails database.yml') parseDatabaseYml(lines, ctx);
  else parseGemfile(lines, ctx);

  const findingErrors = ctx.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = ctx.findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: { format, fileName },
    totalLines: lines.length,
    rows: ctx.rows,
    depItems: ctx.depItems,
    railsItems: ctx.railsItems,
    hygieneItems: ctx.hygieneItems,
    findings: ctx.findings,
    stats: {
      rowCount: ctx.rows.length,
      depCount: ctx.depItems.length,
      railsCount: ctx.railsItems.length,
      hygieneCount: ctx.hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# Ruby & Rails Security Hygiene Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  out.push(`- Files inspected: ${entries.length}`);
  out.push(`- Errors: ${totalErrors}`);
  out.push(`- Warnings: ${totalWarnings}`, '');
  for (const e of entries) {
    out.push(`## ${e.fileName} (${e.parsed.meta.format})`, '');
    out.push(`- Entries: ${e.parsed.stats.rowCount}, Dependencies: ${e.parsed.stats.depCount}, Findings: ${e.parsed.findings.length}`, '');
    if (e.parsed.findings.length) {
      out.push('| Severity | Line | Rule | Target | Message |');
      out.push('| --- | ---: | --- | --- | --- |');
      for (const f of e.parsed.findings) {
        out.push(`| ${f.severity.toUpperCase()} | ${f.line} | \`${f.rule}\` | \`${f.target}\` | ${f.message} |`);
      }
      out.push('');
    } else {
      out.push('No security hygiene findings.', '');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const leftMap = new Map(leftParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const rightMap = new Map(rightParsed.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, r] of rightMap.entries()) {
    if (!leftMap.has(k)) added.push(r);
    else {
      const l = leftMap.get(k);
      if (l.value !== r.value || l.scope !== r.scope || l.risk !== r.risk) {
        changed.push({ name: r.name, kind: r.kind, before: `${l.scope} (${l.value})`, after: `${r.scope} (${r.value})` });
      }
    }
  }
  for (const [k, l] of leftMap.entries()) {
    if (!rightMap.has(k)) removed.push(l);
  }

  const out = [
    `# Ruby & Rails Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Added entries: ${added.length}`,
    `- Removed entries: ${removed.length}`,
    `- Changed entries: ${changed.length}`,
    `- Findings: ${leftParsed.findings.length} -> ${rightParsed.findings.length}`,
    '',
  ];
  if (added.length) {
    out.push('## Added', '');
    for (const r of added) out.push(`- \`${r.name}\` (${r.kind}, ${r.scope}: ${r.value})`);
    out.push('');
  }
  if (removed.length) {
    out.push('## Removed', '');
    for (const r of removed) out.push(`- \`${r.name}\` (${r.kind}, ${r.scope}: ${r.value})`);
    out.push('');
  }
  if (changed.length) {
    out.push('## Changed', '');
    for (const c of changed) out.push(`- \`${c.name}\` (${c.kind}): ${c.before} -> ${c.after}`);
    out.push('');
  }
  return out.join('\n');
}

function csvEsc(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,kind,name,scope,value,security,risk'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.kind, r.name, r.scope, r.value, r.security, r.risk].map(csvEsc).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Ruby & Rails Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Entries: ${parsed.stats.rowCount}`,
    `- Errors: ${parsed.stats.findingErrors}, Warnings: ${parsed.stats.findingWarnings}`,
    '',
    '| Line | Kind | Name | Scope | Value | Status |',
    '| ---: | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.kind} | \`${r.name}\` | ${r.scope} | \`${r.value}\` | ${r.risk} |`);
  }
  return out.join('\n') + '\n';
}

module.exports = {
  detectFormat,
  parseRubyConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
