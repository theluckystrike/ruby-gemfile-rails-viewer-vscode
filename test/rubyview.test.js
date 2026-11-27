'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  detectFormat,
  parseRubyConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
} = require('../src/rubyview');
const { RubyViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

describe('Ruby Gemfile & Rails Viewer parser and model', () => {
  const sampleGemfile = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Gemfile'));
  const sampleDb = fs.readFileSync(path.join(__dirname, '..', 'samples', 'database.yml'));

  it('parses Gemfile sources, ruby version, gems, groups and hygiene findings', () => {
    const parsed = parseRubyConfig(sampleGemfile, 'Gemfile');
    assert.equal(parsed.meta.format, 'Gemfile');
    assert.ok(parsed.stats.rowCount >= 8);
    assert.ok(parsed.stats.depCount >= 6);
    assert.ok(parsed.findings.some((f) => f.rule === 'ruby-insecure-source'));
    assert.ok(parsed.findings.some((f) => f.rule === 'ruby-unpinned-gem' && f.target === 'sidekiq'));
    assert.ok(parsed.findings.some((f) => f.rule === 'ruby-floating-git-branch' && f.target === 'internal_auth'));
    const rspec = parsed.rows.find((r) => r.name === 'rspec-rails');
    assert.ok(rspec);
    assert.equal(rspec.scope, 'development, test');
  });

  it('parses Gemfile.lock specs, dependencies and EOL ruby', () => {
    const lock = [
      'GEM',
      '  remote: http://insecure.example/',
      '  specs:',
      '    rack (3.0.9)',
      '    rails (7.1.3)',
      '      rack (>= 2.2.4)',
      '',
      'DEPENDENCIES',
      '  rails (~> 7.1.3)',
      '',
      'RUBY VERSION',
      '   ruby 2.7.8p225',
      '',
      'BUNDLED WITH',
      '   2.5.6',
    ].join('\n');
    const parsed = parseRubyConfig(lock, 'Gemfile.lock');
    assert.equal(parsed.meta.format, 'Gemfile.lock');
    assert.ok(parsed.findings.some((f) => f.rule === 'ruby-lock-http-remote'));
    assert.ok(parsed.findings.some((f) => f.rule === 'ruby-eol-version'));
    assert.ok(parsed.depItems.some((d) => d.source === 'rails' && d.target === 'rack'));
  });

  it('parses database.yml hardcoded passwords and sslmode disable', () => {
    const parsed = parseRubyConfig(sampleDb, 'database.yml');
    assert.equal(parsed.meta.format, 'Rails database.yml');
    assert.ok(parsed.findings.some((f) => f.rule === 'rails-hardcoded-db-password' && f.target === 'development'));
    assert.ok(parsed.findings.some((f) => f.rule === 'rails-db-ssl-disabled' && f.target === 'development'));
    assert.ok(!parsed.findings.some((f) => f.target === 'production'));
  });

  it('parses .rubocop.yml disabled security cops', () => {
    const yml = [
      'AllCops:',
      '  TargetRubyVersion: 3.3',
      'Security/Eval:',
      '  Enabled: false',
      'Security/YAMLLoad:',
      '  Enabled: true',
    ].join('\n');
    const parsed = parseRubyConfig(yml, '.rubocop.yml');
    assert.equal(parsed.meta.format, 'RuboCop Config');
    assert.ok(parsed.findings.some((f) => f.rule === 'rubocop-security-disabled' && f.target === 'Security/Eval'));
  });

  it('parses *.gemspec dependencies', () => {
    const spec = [
      'Gem::Specification.new do |s|',
      '  s.name = "acme_sdk"',
      '  s.version = "1.2.0"',
      '  s.add_runtime_dependency "faraday", "~> 2.9"',
      '  s.add_development_dependency "rake"',
      'end',
    ].join('\n');
    const parsed = parseRubyConfig(spec, 'acme_sdk.gemspec');
    assert.equal(parsed.meta.format, 'Gemspec');
    assert.ok(parsed.findings.some((f) => f.rule === 'ruby-unpinned-gemspec-dep' && f.target === 'rake'));
  });

  it('supports RubyViewModel filtering, pagination and detail', () => {
    const parsed = parseRubyConfig(sampleGemfile, 'Gemfile');
    const vm = new RubyViewModel(parsed, 'Gemfile', sampleGemfile.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings', text: '' });
    assert.ok(fCount >= 3);
    const rows = vm.rows(0, 10);
    assert.equal(rows.length, fCount);
    const det = vm.detail(rows[0].index);
    assert.ok(det && det.attrs.length > 0);
  });

  it('builds Markdown audit, diff, CSV and Markdown inventory', () => {
    const p1 = parseRubyConfig(sampleGemfile, 'Gemfile');
    const p2 = parseRubyConfig("source 'https://rubygems.org'\ngem 'rails', '~> 7.2.0'\n", 'Gemfile');
    const audit = buildAuditMarkdown([{ fileName: 'Gemfile', parsed: p1 }]);
    assert.match(audit, /Ruby & Rails Security Hygiene Audit/);
    const diff = buildDiffMarkdown('Gemfile.old', p1, 'Gemfile.new', p2);
    assert.match(diff, /Ruby & Rails Config Diff/);
    const csv = buildInventoryCsv(p1);
    assert.match(csv, /^line,kind,name,scope,value,security,risk/m);
    const inv = buildInventoryMarkdown(p1, 'Gemfile');
    assert.match(inv, /Ruby & Rails Inventory/);
  });

  it('generates strict CSP HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'v.js', styleUri: 'v.css', title: 'Gemfile' });
    assert.match(html, /default-src 'none'/);
    assert.match(csp('vscode-webview://x', 'abc'), /script-src 'nonce-abc'/);
    assert.equal(detectFormat('Gemfile', ''), 'Gemfile');
  });
});
