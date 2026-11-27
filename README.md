# Ruby Gemfile & Rails Viewer for VS Code

Inspect `Gemfile`, `Gemfile.lock`, `*.gemspec`, `.rubocop.yml` and `database.yml` files in VS Code without running `bundle`, `ruby`, `rubocop` or connecting to RubyGems. Ruby and Rails projects often pick up plain `http://` gem sources, unpinned gems, floating git branches, disabled RuboCop security cops, or hardcoded database passwords in `database.yml`. This extension parses those configs statically in plain JavaScript with zero network or subprocess calls.

![Ruby Gemfile & Rails Viewer showing gem groups, lockfile pins, Rails database environments and security hygiene audit](images/screenshot.png)

## What it opens

- `Gemfile` manifests (`source`, `ruby`, `gem`, version constraints, `group`, `git`, `branch`, `tag`, `ref`, `path`, `platforms`).
- `Gemfile.lock` snapshots (`GEM` remote specs, direct and transitive dependencies, `PLATFORMS`, `RUBY VERSION`, `BUNDLED WITH`).
- `*.gemspec` files (gem metadata, required Ruby version, runtime and development dependencies).
- `.rubocop.yml` configs (target Ruby version, `inherit_from`, `require`, enabled and disabled cops, security cops).
- `database.yml` Rails configs (environment blocks, database adapters, pool sizes, hosts, SSL mode, and secret hygiene).

## The free part

- Project summary bar: shows format (`Gemfile`, `Gemfile.lock`, `Gemspec`, `RuboCop Config`, or `Rails database.yml`), line count, total entries, groups and edges, Rails and RuboCop rules, hygiene checks, and static findings.
- Entries table: lists every gem, source, group, RuboCop cop, or database environment with scope, version or setting, posture, and finding status.
- Dependencies & Groups view: maps `source -> gem`, `group -> gem`, and `lockfile spec -> dependency` edges.
- Rails & RuboCop view: summarizes database adapters, pool limits, RuboCop cop rules, and target Ruby settings side by side.
- Security Hygiene view: flags `http://` gem sources, unpinned gems, floating `branch:` git sources without `ref:` or `tag:`, hardcoded database passwords, `sslmode: disable`, disabled `Security/*` RuboCop cops, and EOL Ruby versions.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown security audit for one file or a folder, compare two Ruby or Rails config files in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Long Gemfiles, lockfiles and Rails YAML configs hide unpinned gems, insecure HTTP sources and hardcoded credentials across hundreds of lines. A local visual inspector puts the dependency groups, RuboCop posture and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-ruby-gemfile-rails-viewer/](https://vscode.zovo.one/extensions/zovo-ruby-gemfile-rails-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
