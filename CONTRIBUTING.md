# Contributing to unpackvet

Thanks for your interest. unpackvet is a small, focused tool: a read-only
pre-extraction checker for ZIP and TAR archives. Contributions that keep
it small, honest about its scope, and boringly reliable are the most
valuable kind.

## Scope guardrails

Before opening a PR, check it fits the project's boundaries:

- **Read-only, always.** unpackvet must never extract, write, or modify
  archive contents, and must never execute anything from an archive.
- **Not an extractor, not antivirus.** Features that extract files or
  scan contents for malware are out of scope.
- **ZIP + uncompressed TAR first.** Compressed TAR and RAR/7z support is explicitly not in v0.1; please
  discuss in an issue before writing format code beyond ZIP/TAR.
- **Clean-room.** Do not copy code from other archivers or checkers
  (NanaZip, ouch, zipcheck, 7-Zip, WinRAR, …). Reference behaviour and
  prior art in issues is fine; copied code is not.
- **No exaggerated claims.** Docs and messages must not claim an archive
  is "safe", and must not quote size/performance numbers that have not
  been measured on a release build.

## Development setup

```sh
git clone https://github.com/xiaoyuzhou21/unpackvet.git
cd unpackvet
cargo test
cargo run -- check path/to/some-archive.zip --json
```

Requirements: a stable Rust toolchain. No network access is needed to
build or test once dependencies are fetched.

## Making changes

1. Open an issue first for anything beyond a small fix — especially new
   checks, severity changes, or CLI/JSON contract changes. The JSON
   schema and exit codes are a public contract for agents and CI; they
   change only deliberately, with a CHANGELOG entry.
2. Add or update tests. Every check needs at least one fixture archive
   (generated in test code, not committed as a binary blob, where
   practical) that triggers it and one that does not.
3. Run the full gate before pushing:

   ```sh
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```

4. Update `CHANGELOG.md` under "Unreleased" and, if user-facing
   behaviour changed, both READMEs (`README.md` and `README.zh-CN.md`).
5. Keep PRs focused: one check, one fix, or one doc topic per PR.

## Adding a new check

A new finding code needs:

- a stable `SCREAMING_SNAKE_CASE` code name (codes are never renamed
  after release; they may be deprecated),
- a default severity with a one-line justification (would you block
  extraction over this? then `high`/`critical`; otherwise lower),
- a `message` that states the fact and a `suggestion` that states the
  next action,
- tests for true positives *and* plausible false positives,
- a row in the checks table in both READMEs.

## Good first issues

New here? These are scoped to be finishable without deep knowledge of
the codebase. (Maintainers: keep this list in sync with issues labelled
`good first issue`.)

- [ ] **README example audit** — run every command shown in `README.md`
      and `README.zh-CN.md` against a locally built binary and fix any
      output drift.
- [ ] **More mojibake fixtures** — add filename-encoding test cases:
      GBK, Big5, Shift_JIS and EUC-KR names read as Latin-1, plus
      correctly-encoded UTF-8 names that must *not* be flagged.
- [ ] **Windows reserved-name edge cases** — tests for `con.txt`,
      `COM0` (not reserved), `aux.` and trailing-space names, and
      reserved names in nested directories.
- [ ] **Case-collision fixtures** — archives with `a/B.txt` vs `A/b.txt`
      and Unicode case-folding pairs; document which foldings are and
      are not detected.
- [ ] **Double-extension list review** — propose additions/removals to
      the disguise extension pairs, with a real-world example for each.
- [ ] **`--max-ratio` boundary tests** — ratio exactly at, just below,
      and just above the threshold, for both a single entry and the
      whole archive.
- [ ] **Human-output polish** — align the text report's columns and
      wrap long entry names without truncating the path that matters.
- [ ] **Shell completions** — generate and document completions for
      bash/zsh/fish, if the CLI framework in use supports it cleanly.
- [ ] **CI: add a `cargo fmt`/`clippy` job** — split lint from test in
      `.github/workflows/ci.yml` so failures are easier to read.
- [ ] **Docs: "reading a unpackvet report"** — a short guide in `docs/`
      walking through one `block`, one `warn`, and one `ok` report.
- [ ] **Translation review** — native-speaker review of
      `README.zh-CN.md` against `README.md`; flag any place the two
      disagree.
- [ ] **Empty-archive and zero-byte-entry tests** — pin down current
      behaviour for archives with no entries and entries of size 0.

## Reporting bugs

Include: the unpackvet version (`unpackvet --version`), the exact command,
the exit code, the `--json` output, and — if you can share it — a
minimal archive that reproduces the issue. If the archive is sensitive,
a listing of entry names/sizes is usually enough.

False positives are bugs too: if unpackvet blocks an archive you believe
is fine, that report is exactly what we need to tune severities.

## Security issues

See [SECURITY.md](SECURITY.md): report privately via GitHub Private
Vulnerability Reporting instead of opening a public issue.

## License

By contributing, you agree that your contributions are licensed under
the MIT License (see [LICENSE](LICENSE)).
