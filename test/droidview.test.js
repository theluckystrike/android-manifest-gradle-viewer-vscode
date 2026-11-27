'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  detectFormat,
  parseAndroidConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/droidview');
const { DroidViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Android Manifest & SDK Viewer parser and model', () => {
  const sampleManifest = fs.readFileSync(path.join(__dirname, '..', 'samples', 'AndroidManifest.xml'));
  const sampleNsc = fs.readFileSync(path.join(__dirname, '..', 'samples', 'network_security_config.xml'));
  const sampleGradle = fs.readFileSync(path.join(__dirname, '..', 'samples', 'gradle.properties'));
  const sampleProguard = fs.readFileSync(path.join(__dirname, '..', 'samples', 'proguard-rules.pro'));

  it('parses AndroidManifest.xml permissions, SDK targets, components and security findings', () => {
    const parsed = parseAndroidConfig(sampleManifest, 'AndroidManifest.xml');
    assert.equal(parsed.meta.format, 'AndroidManifest.xml');
    assert.equal(parsed.meta.packageName, 'com.example.shopapp');
    assert.equal(parsed.meta.minSdk, '21');
    assert.equal(parsed.meta.targetSdk, '34');
    assert.ok(parsed.stats.rowCount >= 8);
    assert.ok(parsed.findings.some((f) => f.rule === 'android-low-min-sdk'));
    assert.ok(parsed.findings.some((f) => f.rule === 'android-dangerous-permission' && f.target === 'CAMERA'));
    assert.ok(parsed.findings.some((f) => f.rule === 'android-debuggable-enabled'));
    assert.ok(parsed.findings.some((f) => f.rule === 'android-cleartext-traffic'));
    assert.ok(parsed.findings.some((f) => f.rule === 'android-exported-unguarded' && f.target === '.SyncService'));
    assert.ok(parsed.compItems.some((c) => c.source === '.DeepLinkActivity' && c.detail.includes('shopapp://checkout')));
  });

  it('parses network_security_config.xml cleartext and user CA findings', () => {
    const parsed = parseAndroidConfig(sampleNsc, 'network_security_config.xml');
    assert.equal(parsed.meta.format, 'Network Security Config');
    assert.ok(parsed.findings.some((f) => f.rule === 'android-nsc-domain-cleartext'));
    assert.ok(parsed.findings.some((f) => f.rule === 'android-nsc-user-ca'));
  });

  it('parses gradle.properties hardcoded signing password and Jetifier warning', () => {
    const parsed = parseAndroidConfig(sampleGradle, 'gradle.properties');
    assert.equal(parsed.meta.format, 'Gradle Properties');
    assert.ok(parsed.findings.some((f) => f.rule === 'gradle-hardcoded-secret' && f.target === 'RELEASE_KEYSTORE_PASSWORD'));
    assert.ok(parsed.findings.some((f) => f.rule === 'gradle-jetifier-enabled'));
    const secretRow = parsed.rows.find((r) => r.name === 'RELEASE_KEYSTORE_PASSWORD');
    assert.equal(secretRow.value, '(redacted)');
  });

  it('parses proguard-rules.pro directives and flags -dontobfuscate', () => {
    const parsed = parseAndroidConfig(sampleProguard, 'proguard-rules.pro');
    assert.equal(parsed.meta.format, 'ProGuard Rules');
    assert.ok(parsed.findings.some((f) => f.rule === 'proguard-dontobfuscate'));
  });

  it('supports DroidViewModel filtering, pagination and detail', () => {
    const parsed = parseAndroidConfig(sampleManifest, 'AndroidManifest.xml');
    const vm = new DroidViewModel(parsed, 'AndroidManifest.xml', sampleManifest.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 4);
    const rows = vm.rows(0, 10);
    assert.equal(rows.length, fCount);
    const det = vm.detail(rows[0].index);
    assert.ok(det && det.attrs.length > 0);
  });

  it('builds Markdown audit, diff, CSV and Markdown inventory', () => {
    const p1 = parseAndroidConfig(sampleManifest, 'AndroidManifest.xml');
    const p2 = parseAndroidConfig('<manifest package="com.example.shopapp"><uses-sdk android:minSdkVersion="26" android:targetSdkVersion="35"/><application android:allowBackup="false"/></manifest>', 'AndroidManifest.xml');
    const audit = buildAuditMarkdown([{ fileName: 'AndroidManifest.xml', parsed: p1 }]);
    assert.match(audit, /Android Security Hygiene Audit/);
    const diff = buildDiffMarkdown('old.xml', p1, 'new.xml', p2);
    assert.match(diff, /Android Config Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /^line,kind,name,scope,value,security,risk/m);
    const inv = buildInventoryMarkdown(p1, 'AndroidManifest.xml');
    assert.match(inv, /Android Manifest & SDK Inventory/);
  });

  it('generates strict CSP HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'AndroidManifest.xml' });
    assert.match(html, /default-src 'none'/);
    assert.match(csp('vscode-webview://x', 'abc'), /script-src 'nonce-abc'/);
    assert.equal(detectFormat('AndroidManifest.xml', ''), 'AndroidManifest.xml');
  });
});
