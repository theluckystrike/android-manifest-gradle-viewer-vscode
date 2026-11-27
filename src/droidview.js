'use strict';
// Offline static parser & security hygiene auditor for AndroidManifest.xml, network_security_config.xml,
// gradle.properties and proguard-rules.pro. Zero network, zero subprocesses, pure JavaScript.

const DANGEROUS_PERMS = new Set([
  'READ_CONTACTS', 'WRITE_CONTACTS', 'GET_ACCOUNTS',
  'READ_CALL_LOG', 'WRITE_CALL_LOG', 'PROCESS_OUTGOING_CALLS',
  'CAMERA',
  'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION', 'ACCESS_BACKGROUND_LOCATION',
  'RECORD_AUDIO',
  'READ_PHONE_STATE', 'READ_PHONE_NUMBERS', 'CALL_PHONE', 'ANSWER_PHONE_CALLS',
  'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS', 'RECEIVE_MMS',
  'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE', 'MANAGE_EXTERNAL_STORAGE',
  'BODY_SENSORS', 'ACTIVITY_RECOGNITION', 'POST_NOTIFICATIONS',
  'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES', 'QUERY_ALL_PACKAGES',
]);

const SECRET_PROP_RE = /(password|passwd|secret|api[_-]?key|token|keystore\.?pass|signing\.?key)/i;

function detectFormat(fileName, text) {
  const base = String(fileName || '').toLowerCase();
  if (base === 'androidmanifest.xml' || /<manifest\b/i.test(text)) return 'AndroidManifest.xml';
  if (base === 'network_security_config.xml' || /<network-security-config\b/i.test(text)) return 'Network Security Config';
  if (base === 'proguard-rules.pro' || base.endsWith('.pro') || /^\s*-(keep|dontwarn|dontobfuscate|dontshrink)/m.test(text)) return 'ProGuard Rules';
  if (base === 'gradle.properties' || base.endsWith('.properties')) return 'Gradle Properties';
  return 'Android Config';
}

function lineOfOffset(text, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function parseXmlAttrs(str) {
  const attrs = {};
  const re = /([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(str)) !== null) {
    attrs[m[1]] = m[2] !== undefined ? m[2] : m[3];
  }
  return attrs;
}

function makeCtx(format, totalLines) {
  return {
    meta: { format, packageName: '', minSdk: '', targetSdk: '' },
    totalLines,
    rows: [],
    compItems: [],
    permItems: [],
    hygieneItems: [],
    findings: [],
  };
}

function addFinding(ctx, f) {
  ctx.findings.push(f);
  ctx.hygieneItems.push({
    line: f.line,
    target: f.target,
    check: f.rule,
    status: f.severity,
    detail: f.message,
  });
}

function addRow(ctx, r) {
  const rowFindings = ctx.findings.filter((f) => f.line === r.line && f.target === r.name);
  const errorCount = rowFindings.filter((f) => f.severity === 'error').length;
  const warningCount = rowFindings.filter((f) => f.severity === 'warning').length;
  const risk = errorCount > 0
    ? `${errorCount} error${errorCount > 1 ? 's' : ''}${warningCount ? `, ${warningCount} warn` : ''}`
    : (warningCount > 0 ? `${warningCount} warning${warningCount > 1 ? 's' : ''}` : 'ok');
  ctx.rows.push({
    index: ctx.rows.length + 1,
    line: r.line,
    name: r.name,
    scope: r.scope || 'global',
    kind: r.kind || 'entry',
    value: r.value || '',
    security: r.security || 'standard',
    badge: r.badge || r.kind || 'entry',
    risk,
    errorCount,
    warningCount,
    raw: r.raw || '',
    attrs: r.attrs || [],
    findings: rowFindings,
  });
}

function parseAndroidManifest(text, ctx) {
  const manifestMatch = /<manifest\b([^>]*)>/i.exec(text);
  if (manifestMatch) {
    const attrs = parseXmlAttrs(manifestMatch[1]);
    const pkg = attrs.package || '(namespace in Gradle)';
    ctx.meta.packageName = pkg;
    const line = lineOfOffset(text, manifestMatch.index);
    addRow(ctx, {
      line,
      name: pkg,
      scope: 'manifest',
      kind: 'sdk',
      value: attrs['android:versionName'] ? `v${attrs['android:versionName']} (${attrs['android:versionCode'] || '?'})` : 'manifest root',
      security: 'metadata',
      badge: 'manifest',
      raw: manifestMatch[0],
      attrs: Object.entries(attrs).map(([key, value]) => ({ key, value })),
    });
  }

  const sdkRe = /<uses-sdk\b([^>]*)\/?>/gi;
  let m;
  while ((m = sdkRe.exec(text)) !== null) {
    const attrs = parseXmlAttrs(m[1]);
    const line = lineOfOffset(text, m.index);
    const minSdk = Number(attrs['android:minSdkVersion'] || 0);
    const targetSdk = Number(attrs['android:targetSdkVersion'] || 0);
    if (minSdk) ctx.meta.minSdk = String(minSdk);
    if (targetSdk) ctx.meta.targetSdk = String(targetSdk);

    if (minSdk > 0 && minSdk < 23) {
      addFinding(ctx, {
        severity: 'warning',
        category: 'SDK Target',
        rule: 'android-low-min-sdk',
        line,
        target: 'uses-sdk',
        message: `minSdkVersion ${minSdk} is below API 23 (Android 6.0 runtime permissions and modern TLS defaults).`,
      });
    }
    if (targetSdk > 0 && targetSdk < 33) {
      addFinding(ctx, {
        severity: 'warning',
        category: 'SDK Target',
        rule: 'android-outdated-target-sdk',
        line,
        target: 'uses-sdk',
        message: `targetSdkVersion ${targetSdk} is below API 33; Google Play requires recent API targets.`,
      });
    }
    ctx.permItems.push({
      line,
      subject: 'uses-sdk',
      kind: 'sdk',
      setting: `min=${minSdk || '?'} target=${targetSdk || '?'}`,
      detail: attrs['android:maxSdkVersion'] ? `maxSdk=${attrs['android:maxSdkVersion']}` : 'SDK version bounds',
    });
    addRow(ctx, {
      line,
      name: 'uses-sdk',
      scope: 'manifest',
      kind: 'sdk',
      value: `minSdk=${minSdk || '?'}, targetSdk=${targetSdk || '?'}`,
      security: (targetSdk > 0 && targetSdk < 33) || (minSdk > 0 && minSdk < 23) ? 'review' : 'modern',
      badge: 'sdk',
      raw: m[0],
      attrs: Object.entries(attrs).map(([key, value]) => ({ key, value })),
    });
  }

  const permRe = /<uses-permission(?:-sdk-23)?\b([^>]*)\/?>/gi;
  while ((m = permRe.exec(text)) !== null) {
    const attrs = parseXmlAttrs(m[1]);
    const line = lineOfOffset(text, m.index);
    const fullName = attrs['android:name'] || '(unnamed)';
    const shortName = fullName.replace(/^android\.permission\./, '');
    const isDangerous = DANGEROUS_PERMS.has(shortName);
    if (isDangerous) {
      addFinding(ctx, {
        severity: 'warning',
        category: 'Permissions',
        rule: 'android-dangerous-permission',
        line,
        target: shortName,
        message: `Dangerous or sensitive Android permission ${fullName} requires runtime justification and least-privilege review.`,
      });
    }
    ctx.permItems.push({
      line,
      subject: shortName,
      kind: 'permission',
      setting: isDangerous ? 'dangerous' : 'normal',
      detail: fullName,
    });
    addRow(ctx, {
      line,
      name: shortName,
      scope: 'uses-permission',
      kind: 'permission',
      value: fullName,
      security: isDangerous ? 'dangerous' : 'normal',
      badge: isDangerous ? 'dangerous' : 'permission',
      raw: m[0],
      attrs: Object.entries(attrs).map(([key, value]) => ({ key, value })),
    });
  }

  const appMatch = /<application\b([^>]*)>/i.exec(text);
  if (appMatch) {
    const attrs = parseXmlAttrs(appMatch[1]);
    const line = lineOfOffset(text, appMatch.index);
    const flags = [];
    if (attrs['android:debuggable'] === 'true') {
      flags.push('debuggable=true');
      addFinding(ctx, {
        severity: 'error',
        category: 'Application',
        rule: 'android-debuggable-enabled',
        line,
        target: 'application',
        message: 'android:debuggable="true" allows attaching debuggers and extracting private app data in release builds.',
      });
    }
    if (attrs['android:usesCleartextTraffic'] === 'true') {
      flags.push('usesCleartextTraffic=true');
      addFinding(ctx, {
        severity: 'error',
        category: 'Network',
        rule: 'android-cleartext-traffic',
        line,
        target: 'application',
        message: 'android:usesCleartextTraffic="true" permits unencrypted HTTP traffic across the application.',
      });
    }
    if (attrs['android:allowBackup'] === 'true') {
      flags.push('allowBackup=true');
      addFinding(ctx, {
        severity: 'warning',
        category: 'Application',
        rule: 'android-allow-backup',
        line,
        target: 'application',
        message: 'android:allowBackup="true" can expose local app data via adb backup unless restricted with dataExtractionRules.',
      });
    }
    if (attrs['android:networkSecurityConfig']) {
      flags.push(`networkSecurityConfig=${attrs['android:networkSecurityConfig']}`);
    }
    ctx.permItems.push({
      line,
      subject: 'application',
      kind: 'application',
      setting: flags.join(', ') || 'hardened defaults',
      detail: attrs['android:name'] || attrs['android:label'] || '<application>',
    });
    addRow(ctx, {
      line,
      name: 'application',
      scope: 'manifest',
      kind: 'application',
      value: flags.join(', ') || (attrs['android:label'] || 'default flags'),
      security: (attrs['android:debuggable'] === 'true' || attrs['android:usesCleartextTraffic'] === 'true') ? 'insecure' : 'reviewed',
      badge: 'app',
      raw: appMatch[0],
      attrs: Object.entries(attrs).map(([key, value]) => ({ key, value })),
    });
  }

  const compRe = /<(activity|activity-alias|service|receiver|provider)\b([^>]*)(?:\/>|>([\s\S]*?)<\/\1>)/gi;
  while ((m = compRe.exec(text)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = parseXmlAttrs(m[2]);
    const body = m[3] || '';
    const line = lineOfOffset(text, m.index);
    const compName = attrs['android:name'] || `(${tag})`;
    const exported = attrs['android:exported'];
    const perm = attrs['android:permission'] || attrs['android:readPermission'] || attrs['android:writePermission'] || '';
    const hasIntentFilter = /<intent-filter\b/i.test(body);

    const actions = [];
    const schemes = [];
    let im;
    const actRe = /<action\b[^>]*android:name\s*=\s*["']([^"']+)["']/gi;
    while ((im = actRe.exec(body)) !== null) actions.push(im[1]);
    const dataRe = /<data\b([^>]*)\/?>/gi;
    while ((im = dataRe.exec(body)) !== null) {
      const da = parseXmlAttrs(im[1]);
      if (da['android:scheme']) {
        schemes.push(`${da['android:scheme']}://${da['android:host'] || '*'}${da['android:pathPrefix'] || da['android:path'] || ''}`);
      }
    }

    const isLauncher = actions.includes('android.intent.action.MAIN') && /android\.intent\.category\.LAUNCHER/.test(body);
    if (exported === 'true' && !perm && !isLauncher) {
      addFinding(ctx, {
        severity: tag === 'provider' || tag === 'service' ? 'error' : 'warning',
        category: 'Components',
        rule: 'android-exported-unguarded',
        line,
        target: compName,
        message: `Exported <${tag}> ${compName} has android:exported="true" without an android:permission guard.`,
      });
    } else if (hasIntentFilter && exported === undefined) {
      addFinding(ctx, {
        severity: 'warning',
        category: 'Components',
        rule: 'android-missing-exported',
        line,
        target: compName,
        message: `<${tag}> ${compName} declares an <intent-filter> without explicit android:exported (required on Android 12+ / API 31+).`,
      });
    }

    const intentSummary = [...actions.map((a) => a.replace(/^android\.intent\.action\./, '')), ...schemes].join(', ');
    ctx.compItems.push({
      line,
      source: compName,
      relation: tag,
      target: exported === 'true' ? 'exported=true' : (exported === 'false' ? 'exported=false' : 'exported=unset'),
      detail: intentSummary || (perm ? `permission=${perm}` : 'no intent-filter'),
    });
    addRow(ctx, {
      line,
      name: compName,
      scope: tag,
      kind: 'component',
      value: intentSummary || (exported ? `exported=${exported}` : 'internal'),
      security: exported === 'true' ? (perm ? 'exported+perm' : (isLauncher ? 'launcher' : 'exported-open')) : 'private',
      badge: tag,
      raw: m[0].slice(0, 600),
      attrs: [
        ...Object.entries(attrs).map(([key, value]) => ({ key, value })),
        ...(actions.length ? [{ key: 'intent.actions', value: actions.join(', ') }] : []),
        ...(schemes.length ? [{ key: 'intent.deepLinks', value: schemes.join(', ') }] : []),
      ],
    });
  }
}

function parseNetworkSecurityConfig(text, ctx) {
  const cfgRe = /<(base-config|domain-config|debug-overrides)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
  let m;
  while ((m = cfgRe.exec(text)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = parseXmlAttrs(m[2]);
    const body = m[3] || '';
    const line = lineOfOffset(text, m.index);
    const cleartext = attrs.cleartextTrafficPermitted === 'true';

    const domains = [];
    const domRe = /<domain\b[^>]*>([^<]+)<\/domain>/gi;
    let dm;
    while ((dm = domRe.exec(body)) !== null) domains.push(dm[1].trim());
    const name = domains.length ? domains.join(', ') : tag;

    const certs = [];
    const certRe = /<certificates\b([^>]*)\/?>/gi;
    while ((dm = certRe.exec(body)) !== null) {
      const ca = parseXmlAttrs(dm[1]);
      if (ca.src) certs.push(ca.src);
    }
    const pins = [];
    const pinRe = /<pin\b[^>]*>([^<]+)<\/pin>/gi;
    while ((dm = pinRe.exec(body)) !== null) pins.push(dm[1].trim());

    if (cleartext && tag === 'base-config') {
      addFinding(ctx, {
        severity: 'error',
        category: 'Network',
        rule: 'android-nsc-base-cleartext',
        line,
        target: name,
        message: 'base-config enables cleartextTrafficPermitted="true" for all domains.',
      });
    } else if (cleartext && tag === 'domain-config') {
      addFinding(ctx, {
        severity: 'warning',
        category: 'Network',
        rule: 'android-nsc-domain-cleartext',
        line,
        target: name,
        message: `domain-config allows cleartext HTTP traffic for ${name}.`,
      });
    }
    if (tag !== 'debug-overrides' && certs.includes('user')) {
      addFinding(ctx, {
        severity: 'warning',
        category: 'Network',
        rule: 'android-nsc-user-ca',
        line,
        target: name,
        message: `${tag} trusts user-installed CA certificates (src="user") outside debug-overrides.`,
      });
    }

    ctx.permItems.push({
      line,
      subject: name,
      kind: tag,
      setting: `cleartext=${cleartext ? 'true' : 'false'}${certs.length ? `, trust=${certs.join('+')}` : ''}`,
      detail: pins.length ? `${pins.length} cert pin(s)` : 'no pin-set',
    });
    addRow(ctx, {
      line,
      name,
      scope: tag,
      kind: 'network',
      value: `cleartext=${cleartext ? 'true' : 'false'}${pins.length ? `, pins=${pins.length}` : ''}`,
      security: cleartext ? 'cleartext' : (certs.includes('user') ? 'user-ca' : 'tls'),
      badge: tag,
      raw: m[0].slice(0, 600),
      attrs: [
        { key: 'section', value: tag },
        { key: 'cleartextTrafficPermitted', value: String(cleartext) },
        ...(domains.length ? [{ key: 'domains', value: domains.join(', ') }] : []),
        ...(certs.length ? [{ key: 'trustAnchors', value: certs.join(', ') }] : []),
        ...(pins.length ? [{ key: 'pins', value: `${pins.length} SHA-256 pin(s)` }] : []),
      ],
    });
  }
}

function parseGradleProperties(text, ctx) {
  const lines = text.split(/\r?\n/);
  lines.forEach((rawLine, idx) => {
    const line = idx + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) return;
    const eq = trimmed.search(/[=:]/);
    if (eq < 1) return;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim();

    let security = 'build';
    if (SECRET_PROP_RE.test(key) && val && !/^(\$\{|\$[A-Z_]|<|REPLACE|CHANGE_ME|YOUR_)/i.test(val)) {
      security = 'secret';
      addFinding(ctx, {
        severity: 'error',
        category: 'Secrets',
        rule: 'gradle-hardcoded-secret',
        line,
        target: key,
        message: `Property ${key} appears to contain a hardcoded signing password or secret in gradle.properties.`,
      });
    }
    if (key === 'android.enableJetifier' && val.toLowerCase() === 'true') {
      security = 'legacy';
      addFinding(ctx, {
        severity: 'warning',
        category: 'Build Hygiene',
        rule: 'gradle-jetifier-enabled',
        line,
        target: key,
        message: 'android.enableJetifier=true slows Gradle builds; migrate remaining support libraries to AndroidX.',
      });
    }
    ctx.permItems.push({
      line,
      subject: key,
      kind: 'gradle-prop',
      setting: security === 'secret' ? '(redacted)' : val,
      detail: 'gradle.properties',
    });
    addRow(ctx, {
      line,
      name: key,
      scope: key.split('.')[0] || 'gradle',
      kind: 'gradle',
      value: security === 'secret' ? '(redacted)' : val,
      security,
      badge: 'gradle',
      raw: security === 'secret' ? `${key}=<redacted>` : trimmed,
      attrs: [
        { key: 'property', value: key },
        { key: 'value', value: security === 'secret' ? '(redacted)' : val },
      ],
    });
  });
}

function parseProguardRules(text, ctx) {
  const lines = text.split(/\r?\n/);
  lines.forEach((rawLine, idx) => {
    const line = idx + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const m = /^(-[a-zA-Z0-9_-]+)(?:\s+(.*))?$/.exec(trimmed);
    if (!m) return;
    const directive = m[1];
    const arg = (m[2] || '').trim();
    let security = 'r8-rule';

    if (directive === '-dontobfuscate') {
      security = 'weak';
      addFinding(ctx, {
        severity: 'error',
        category: 'Obfuscation',
        rule: 'proguard-dontobfuscate',
        line,
        target: directive,
        message: '-dontobfuscate disables symbol obfuscation in release builds.',
      });
    } else if (directive === '-dontshrink') {
      security = 'weak';
      addFinding(ctx, {
        severity: 'warning',
        category: 'Shrinking',
        rule: 'proguard-dontshrink',
        line,
        target: directive,
        message: '-dontshrink disables dead-code removal and increases APK/AAB size.',
      });
    } else if (directive === '-dontwarn' && (arg === '**' || arg === '*')) {
      security = 'broad';
      addFinding(ctx, {
        severity: 'warning',
        category: 'Build Hygiene',
        rule: 'proguard-wildcard-dontwarn',
        line,
        target: directive,
        message: `-dontwarn ${arg} suppresses all R8/ProGuard missing-class warnings globally.`,
      });
    } else if (directive === '-keep' && /class\s+\*\*/.test(arg)) {
      security = 'broad';
      addFinding(ctx, {
        severity: 'warning',
        category: 'Shrinking',
        rule: 'proguard-broad-keep',
        line,
        target: directive,
        message: 'Wildcard -keep class ** prevents R8 from shrinking and obfuscating application classes.',
      });
    }

    ctx.compItems.push({
      line,
      source: directive,
      relation: 'proguard',
      target: arg || '(flag)',
      detail: security,
    });
    addRow(ctx, {
      line,
      name: directive,
      scope: 'proguard',
      kind: 'proguard',
      value: arg || '(flag)',
      security,
      badge: 'r8',
      raw: trimmed,
      attrs: [
        { key: 'directive', value: directive },
        { key: 'rule', value: arg || '(none)' },
      ],
    });
  });
}

function parseAndroidConfig(input, fileName = 'AndroidManifest.xml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const totalLines = text ? text.split(/\r?\n/).length : 0;
  const format = detectFormat(fileName, text);
  const ctx = makeCtx(format, totalLines);

  if (format === 'AndroidManifest.xml') parseAndroidManifest(text, ctx);
  else if (format === 'Network Security Config') parseNetworkSecurityConfig(text, ctx);
  else if (format === 'Gradle Properties') parseGradleProperties(text, ctx);
  else if (format === 'ProGuard Rules') parseProguardRules(text, ctx);
  else parseAndroidManifest(text, ctx);

  const findingErrors = ctx.findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = ctx.findings.filter((f) => f.severity === 'warning').length;
  ctx.stats = {
    rowCount: ctx.rows.length,
    compCount: ctx.compItems.length,
    permCount: ctx.permItems.length,
    hygieneCount: ctx.hygieneItems.length,
    findingErrors,
    findingWarnings,
  };
  return ctx;
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const head = 'line,kind,name,scope,value,security,risk';
  const lines = parsed.rows.map((r) => [
    r.line, r.kind, r.name, r.scope, r.value, r.security, r.risk,
  ].map(csvCell).join(','));
  return [head, ...lines].join('\n') + '\n';
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# Android Manifest & SDK Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Lines: ${parsed.totalLines}`,
    `- Entries: ${parsed.stats.rowCount}`,
    `- Findings: ${parsed.stats.findingErrors} error(s), ${parsed.stats.findingWarnings} warning(s)`,
    '',
    '| Line | Kind | Name | Scope | Value | Posture | Status |',
    '| ---: | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.kind} | \`${r.name}\` | ${r.scope} | ${String(r.value).replace(/\|/g, '\\|')} | ${r.security} | ${r.risk} |`);
  }
  return out.join('\n') + '\n';
}

function buildAuditMarkdown(entries) {
  const out = ['# Android Security Hygiene Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  out.push(`- Files audited: ${entries.length}`);
  out.push(`- Errors: ${totalErrors}`);
  out.push(`- Warnings: ${totalWarnings}`);
  out.push('');
  for (const e of entries) {
    out.push(`## ${e.fileName} (${e.parsed.meta.format})`);
    out.push('');
    if (!e.parsed.findings.length) {
      out.push('No static security findings.');
      out.push('');
      continue;
    }
    out.push('| Severity | Rule | Line | Target | Message |');
    out.push('| --- | --- | ---: | --- | --- |');
    for (const f of e.parsed.findings) {
      out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message.replace(/\|/g, '\\|')} |`);
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lMap = new Map(left.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const rMap = new Map(right.rows.map((r) => [`${r.kind}:${r.name}`, r]));
  const added = [];
  const removed = [];
  const changed = [];
  for (const [k, r] of rMap) {
    if (!lMap.has(k)) added.push(r);
    else {
      const l = lMap.get(k);
      if (l.value !== r.value || l.security !== r.security) changed.push({ left: l, right: r });
    }
  }
  for (const [k, l] of lMap) {
    if (!rMap.has(k)) removed.push(l);
  }
  const out = [
    `# Android Config Diff: ${leftName} vs ${rightName}`,
    '',
    `- Baseline: ${leftName} (${left.stats.rowCount} entries, ${left.stats.findingErrors} errors, ${left.stats.findingWarnings} warnings)`,
    `- Target: ${rightName} (${right.stats.rowCount} entries, ${right.stats.findingErrors} errors, ${right.stats.findingWarnings} warnings)`,
    `- Added: ${added.length}, Removed: ${removed.length}, Changed: ${changed.length}`,
    '',
    '## Added',
    ...(added.length ? added.map((r) => `- \`${r.name}\` (${r.kind}): ${r.value} [${r.security}]`) : ['- None']),
    '',
    '## Removed',
    ...(removed.length ? removed.map((r) => `- \`${r.name}\` (${r.kind}): ${r.value} [${r.security}]`) : ['- None']),
    '',
    '## Changed',
    ...(changed.length ? changed.map((c) => `- \`${c.right.name}\` (${c.right.kind}): \`${c.left.value}\` -> \`${c.right.value}\` (${c.left.security} -> ${c.right.security})`) : ['- None']),
    '',
  ];
  return out.join('\n');
}

module.exports = {
  detectFormat,
  parseAndroidConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
};
