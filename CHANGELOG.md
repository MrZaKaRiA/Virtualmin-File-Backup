# Changelog

All notable changes to the File Backup Webmin module are documented here.

## [1.0.0] — 2026-06-23

Initial release. A hardened, point-and-click successor to the classic
"`zip up every public_html` and `rclone sync`" shell script.

### Added
- **Automatic web-root discovery** — finds every `public_html` across hosting
  accounts, domains and sub-domains, covering Virtualmin
  (`/home/*/public_html`, `/home/*/domains/*/public_html`), cPanel and Plesk
  (`/var/www/vhosts/*[/*]/public_html`) and generic `/var/www` / `/srv/www`
  layouts. Scan patterns and extra paths are configurable.
- **Exact domain names** — when `virtualmin list-domains` is available the real
  domain/sub-domain name is used to label and name each archive, even when the
  account directory differs from the domain.
- **One `.zip` per site, named after the domain** — `example.com.zip`,
  `blog.example.com.zip`, … Archive members are stored relative to the web-root
  so a restore drops straight back into `public_html`.
- Timestamped backup **sets** with `manifest.json` and `SHA256SUMS` integrity
  files; configurable zip compression level and exclude patterns.
- Optional **at-rest encryption** with GnuPG (AES-256 symmetric).
- **Retention** by set count and/or age, deleting only timestamp-named sets.
- **Cloud upload** via rclone: Amazon S3 (and S3-compatible), Dropbox, Google
  Drive — copy (safe) or sync modes; the whole set is uploaded into one folder
  per run. Remotes already configured in the host's `rclone.conf` can be
  imported in one click.
- **Browse / verify checksums / download / restore** from the web UI, with a
  clean-restore option that empties the web-root before extracting.
- **Scheduled** backups via Webmin's cron module, with a CLI/cron runner
  (`filebackup-run.pl`). A schedule can pin a fixed set of web-roots or back up
  **all** web-roots present at run time, so new domains are included
  automatically.
- Per-user **ACLs**: view, backup, restore, remotes, schedule, delete.

### Security
- GnuPG passphrases and rclone keys/tokens are never placed on a command line
  (argv) — GnuPG via `--passphrase-fd`, and a module-owned `0600` rclone config.
- Web-root discovery uses Perl's `File::Glob` (no shell), and every shell
  command is built from literal flags plus `&sq()`-escaped values.
- A backup or restore only ever touches a web-root that discovery currently
  reports, or a path the administrator explicitly configured — never an
  arbitrary path; restore refuses unknown targets and symlinked web-roots.
- Retention/deletion is confined to timestamp-named child directories of the
  backup folder (no `rm -rf`, no `find -exec`), and never follows a symlink.
- All state changes are POST-only, individually ACL-gated, and audited with
  `webmin_log` (secrets are never logged).
