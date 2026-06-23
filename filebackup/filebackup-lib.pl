# filebackup-lib.pl
# Core library for the File Backup Webmin module.
#
# WHAT THIS MODULE DOES
# ---------------------
# It auto-detects every "public_html" web-root that belongs to a hosting account,
# domain or sub-domain (Virtualmin / cPanel / Plesk style layouts), archives each
# one into its OWN .zip file named after the domain/sub-domain, and optionally
# uploads the whole backup set to one or more cloud destinations through rclone
# (S3, Dropbox, Google Drive, ...). Retention, SHA-256 checksums, optional GnuPG
# encryption and scheduled (cron) runs are included.
#
# SECURITY MODEL
# --------------
# Webmin's command runners (execute_command / backquote_command) execute through
# "/bin/sh -c", so every byte of a command string is shell-interpreted. This
# module therefore NEVER interpolates raw input into a command string. The rules:
#
#   1. Every value that originates from CGI input, the module config, a schedule
#      or filesystem discovery is wrapped with &sq() (single-quote shell escaping)
#      before being placed in a command string. Constant flags are literals.
#   2. Site discovery uses Perl's File::Glob (NOT a shell glob), so a crafted
#      directory name can never break out into a command.
#   3. A backup or restore only ever touches a web-root that discovery currently
#      reports, or a path the administrator explicitly added in the module config.
#      A request naming any other path is refused - this is never a
#      write-/read-anywhere primitive.
#   4. Retention DELETION only ever removes direct children of the configured
#      backup directory whose names match this module's timestamp pattern, and
#      never follows a symlink. There is no "rm -rf" and no "find -exec rm".
#   5. Cloud tokens / access keys are written to a 0600 rclone config file, never
#      passed on argv; GnuPG passphrases are streamed on STDIN via --passphrase-fd.
#   6. Read-only commands pass $safe=1; mutations pass $safe=0 so Webmin's
#      read-only-mode veto applies. ACL gating and &webmin_log auditing live in
#      the CGIs.

BEGIN { push(@INC, ".."); };

use strict;
use warnings;
use WebminCore;
use POSIX qw(strftime);
use File::Copy qw(move copy);
use File::Glob qw(:bsd_glob);

init_config();

our (%config, %text, %gconfig);
our ($module_config_directory, $module_name, $remote_user, $config_directory);

# JSON::PP ships with core Perl (>= 5.14). Load lazily, degrade gracefully.
my $have_json = eval { require JSON::PP; 1; };

# Per-module state directories (live under /etc/webmin/<module>, root-only).
our $schedules_dir = "$module_config_directory/schedules";
our $logs_dir      = "$module_config_directory/logs";
our $stash_dir     = "$module_config_directory/.stash";
our $rclone_config = "$module_config_directory/rclone.conf";

# Default glob patterns used to discover web-roots when the admin has not
# overridden scan_roots. Each pattern MUST end in "/public_html". They cover the
# common Virtualmin, cPanel and Plesk on-disk layouts.
our @DEFAULT_SCAN_ROOTS = (
	'/home/*/public_html',                  # Virtualmin/cPanel primary domain
	'/home/*/domains/*/public_html',        # Virtualmin sub-servers (sub-domains)
	'/var/www/*/public_html',               # generic
	'/var/www/vhosts/*/public_html',        # Plesk primary
	'/var/www/vhosts/*/*/public_html',      # Plesk sub-domains
	'/srv/www/*/public_html',
	'/srv/www/vhosts/*/public_html',
	);

# ----------------------------------------------------------------------------
# Shell quoting and validation
# ----------------------------------------------------------------------------

# sq(STRING) - single-quote-escape ONE shell token for /bin/sh.
sub sq
{
my ($s) = @_;
$s = '' if (!defined($s));
$s =~ s/'/'\\''/g;
return "'".$s."'";
}

# A schedule id / remote name: our own safe identifier.
sub is_valid_id
{
my ($v) = @_;
return defined($v) && $v =~ /^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$/;
}

# An absolute, traversal-free host path.
sub valid_abs_path
{
my ($p) = @_;
return 0 if (!defined($p) || $p eq '');
return 0 if ($p =~ /[\0\n\r]/);
return 0 if ($p !~ m!^/!);
return 0 if ($p =~ m!(^|/)\.\.(/|$)!);
return 1;
}

# A remote sub-path (relative, no traversal, no leading slash).
sub valid_remote_path
{
my ($p) = @_;
return 1 if (!defined($p) || $p eq '');
return 0 if ($p =~ /[\0\n\r]/);
return 0 if ($p =~ m!(^|/)\.\.(/|$)!);
return 0 if ($p =~ m!^/!);
return 1;
}

# A secret that is safe to store and stream (no newlines).
sub valid_secret
{
my ($v) = @_;
return 1 if (!defined($v) || $v eq '');
return $v !~ /[\0\n\r]/;
}

# A free token that must not contain control chars / NULs and not begin "-".
sub is_clean_token
{
my ($v) = @_;
return defined($v) && $v ne '' && $v !~ /[\0\n\r]/ && $v !~ /^-/;
}

# sanitize a domain into a safe output filename component.
sub safe_filename
{
my ($v) = @_;
$v = 'site' if (!defined($v) || $v eq '');
$v =~ s/[^A-Za-z0-9_.\-]/_/g;
$v =~ s/^\.+//;
return $v eq '' ? 'site' : $v;
}

# scrub_record(\%h) - collapse CR/LF in every value to a single space, so an
# embedded newline can never corrupt Webmin's one-value-per-line config files.
sub scrub_record
{
my ($h) = @_;
foreach my $k (keys %$h) {
	$h->{$k} =~ s/[\r\n]+/ /g if (defined($h->{$k}));
	}
}

# ----------------------------------------------------------------------------
# Low-level execution
# ----------------------------------------------------------------------------

# run_cmd(CMD, [STDIN_REF], [SAFE], [\%ENV]) -> ($failed, $stdout, $stderr)
sub run_cmd
{
my ($cmd, $stdin, $safe, $env) = @_;
$safe = 0 if (!defined($safe));
local %ENV = %ENV;
if (ref($env) eq 'HASH') {
	foreach my $k (keys %$env) { $ENV{$k} = $env->{$k}; }
	}
my ($out, $err);
my $status = &execute_command($cmd, $stdin, \$out, \$err, 0, $safe);
return (($status != 0 ? 1 : 0), defined($out) ? $out : '', defined($err) ? $err : '');
}

# Path of a tool, or undef.
sub tool { return scalar(&has_command($_[0])); }

sub zip_installed   { return &has_command('zip')   ? 1 : 0; }
sub unzip_installed { return &has_command('unzip') ? 1 : 0; }

sub ensure_dir
{
my ($dir, $mode) = @_;
$mode = 0700 if (!defined($mode));
if (!-d $dir) { &make_dir($dir, $mode, 1); }
chmod($mode, $dir);
}

# ----------------------------------------------------------------------------
# Web-root (public_html) discovery
# ----------------------------------------------------------------------------

# scan_roots() -> list of glob patterns to search (from config, else defaults).
# Only absolute patterns ending in /public_html are honoured.
sub scan_roots
{
my @pats;
my $cfg = $config{'scan_roots'};
if (defined($cfg) && $cfg =~ /\S/) {
	@pats = grep { /\S/ } split(/[\s]+/, $cfg);
	}
else {
	@pats = @DEFAULT_SCAN_ROOTS;
	}
return grep { m!^/! && m!/public_html$! && $_ !~ /[\0\n\r]/ } @pats;
}

# extra_paths() -> list of additional absolute public_html paths the admin has
# explicitly configured (always trusted, validated as absolute & traversal-free).
sub extra_paths
{
my @out;
foreach my $p (split(/[\s]+/, $config{'extra_paths'} || '')) {
	next if ($p !~ /\S/);
	push(@out, $p) if (&valid_abs_path($p));
	}
return @out;
}

# exclude_patterns() -> list of raw zip "-x" patterns from config.
sub exclude_patterns
{
return grep { /\S/ } split(/[\s]+/, $config{'exclude_patterns'} || '');
}

# virtualmin_homes() -> { home-directory => domain-name }. Parsed from
# "virtualmin list-domains --multiline" when the command is present and enabled.
# Lets us name a primary domain correctly even when its account/home directory
# name differs from the domain (e.g. /home/example -> example.com).
sub virtualmin_homes
{
my %map;
return \%map if (defined($config{'use_virtualmin'}) && !$config{'use_virtualmin'});
my $vm = &has_command('virtualmin');
return \%map if (!$vm);
my ($f, $out) = &run_cmd(&sq($vm).' list-domains --multiline', undef, 1);
return \%map if ($f);
my $cur;
foreach my $line (split(/\r?\n/, $out)) {
	if ($line =~ /^(\S.*?)\s*$/ && $line !~ /^\s/) {
		$cur = $1;     # an un-indented line is a domain name header
		}
	elsif (defined($cur) && $line =~ /^\s+Home directory:\s*(.+?)\s*$/) {
		my $home = $1;
		$home =~ s!/+$!!;
		$map{$home} = $cur if ($home =~ m!^/!);
		}
	}
return \%map;
}

# label_from_path(PUBLIC_HTML_PATH) -> ($domain, $type). Derives the domain or
# sub-domain name from where the web-root sits in common hosting layouts.
sub label_from_path
{
my ($ph) = @_;
$ph = '' if (!defined($ph));
(my $p = $ph) =~ s!/+$!!;
if ($p =~ m!/domains/([^/]+)/public_html$!)            { return ($1, 'subdomain'); }
if ($p =~ m!/var/www/vhosts/([^/]+)/([^/]+)/public_html$!) { return ($2, 'subdomain'); }
if ($p =~ m!/var/www/vhosts/([^/]+)/public_html$!)     { return ($1, 'domain'); }
if ($p =~ m!/home/([^/]+)/public_html$!)               { return ($1, 'domain'); }
if ($p =~ m!/([^/]+)/public_html$!)                    { return ($1, 'domain'); }
return ('site', 'domain');
}

# detect_sites() -> sorted list of { path, domain, type, home }, one per
# discovered (and currently existing) public_html directory. De-duplicated by
# resolved path. Virtualmin domain names override the path-derived label.
sub detect_sites
{
my $homes = &virtualmin_homes();
my %bypath;

my $add = sub {
	my ($ph) = @_;
	$ph =~ s!/+$!!;
	return if ($ph !~ m!/public_html$! || !-d $ph || -l $ph);
	return if (exists $bypath{$ph});
	(my $home = $ph) =~ s!/public_html$!!;
	my ($domain, $type) = &label_from_path($ph);
	if (defined($homes->{$home}) && $homes->{$home} ne '') {
		$domain = $homes->{$home};
		$type = ($home =~ m!/domains/[^/]+$!) ? 'subdomain' : 'domain';
		}
	$bypath{$ph} = { 'path' => $ph, 'home' => $home,
			 'domain' => $domain, 'type' => $type };
	};

# 1) Virtualmin-declared homes (authoritative names), where a web-root exists.
foreach my $home (keys %$homes) {
	&$add("$home/public_html");
	}

# 2) Filesystem glob of the configured scan roots (finds everything on disk,
#    including accounts Virtualmin does not manage). bsd_glob does NOT shell out.
my $limit = 10000;
foreach my $pat (&scan_roots()) {
	foreach my $hit (bsd_glob($pat, GLOB_NOSORT)) {
		&$add($hit);
		last if (--$limit <= 0);
		}
	last if ($limit <= 0);
	}

# 3) Admin-configured extra paths.
foreach my $p (&extra_paths()) { &$add($p); }

return sort { $a->{'domain'} cmp $b->{'domain'} || $a->{'path'} cmp $b->{'path'} }
	values %bypath;
}

# is_known_site(PATH) -> 1 when PATH is a web-root discovery currently reports, or
# an admin-configured extra path. Gate for every backup/restore target.
sub is_known_site
{
my ($p) = @_;
return 0 if (!&valid_abs_path($p));
(my $q = $p) =~ s!/+$!!;
foreach my $s (&detect_sites()) { return 1 if ($s->{'path'} eq $q); }
foreach my $e (&extra_paths())  { (my $r = $e) =~ s!/+$!!; return 1 if ($r eq $q); }
return 0;
}

# site_domain(PATH) -> the domain label discovery assigns to PATH (or a derived
# fallback). Used to name the output .zip.
sub site_domain
{
my ($p) = @_;
(my $q = $p) =~ s!/+$!!;
foreach my $s (&detect_sites()) { return $s->{'domain'} if ($s->{'path'} eq $q); }
my ($d) = &label_from_path($q);
return $d;
}

# dir_has_entries(DIR) -> 1 if DIR contains at least one entry (incl. dotfiles).
sub dir_has_entries
{
my ($dir) = @_;
opendir(my $dh, $dir) || return 0;
my $found = 0;
while (defined(my $e = readdir($dh))) {
	next if ($e eq '.' || $e eq '..');
	$found = 1; last;
	}
closedir($dh);
return $found;
}

# dir_size_kb(DIR) -> apparent size in KB via "du -sk", or undef.
sub dir_size_kb
{
my ($dir) = @_;
return undef if (!-d $dir);
my ($f, $out) = &run_cmd("du -sk ".&sq($dir)." 2>/dev/null", undef, 1);
return undef if ($f);
return ($out =~ /^(\d+)/) ? int($1) : undef;
}

# ----------------------------------------------------------------------------
# Archiving (one .zip per web-root)
# ----------------------------------------------------------------------------

# zip_dir(SRCDIR, OUTFILE, LEVEL) -> ($failed, $errtext). Archives the CONTENTS
# of SRCDIR (relative to its root) into OUTFILE using the host "zip" tool.
sub zip_dir
{
my ($src, $out, $level) = @_;
&valid_abs_path($src) || return (1, "Invalid source path");
return (1, "Source is not a directory") if (!-d $src);
my $zip = &has_command('zip') || return (1, "zip is not installed on the host");
my $lvl = (defined($level) && $level =~ /^\d$/) ? "-".$level : "-6";
# -r recurse, -q quiet, -X drop extra file attributes for portability.
# When NOT following symlinks, -y stores the link itself (cannot escape the tree).
my $sym = $config{'follow_symlinks'} ? '' : ' -y';
my $exc = '';
foreach my $pat (&exclude_patterns()) { $exc .= ' -x '.&sq($pat); }
# cd into the web-root so archive members are stored relative to it (clean
# restore straight back into a public_html). OUTFILE is absolute.
my $cmd = 'cd '.&sq($src).' && '.&sq($zip).' -r -q -X '.$lvl.$sym.' '.&sq($out).' .'.$exc;
my ($f, $o, $e) = &run_cmd($cmd, undef, 0);
# zip exit 12 = "nothing to do" (empty tree). The caller pre-checks for an empty
# directory, so reaching here with 12 is a genuine (if benign) condition.
return ($f, $e || $o);
}

# encrypt_file($path, $passphrase) -> ($failed, $newpath, $err). GnuPG symmetric.
sub encrypt_file
{
my ($path, $pass) = @_;
return (1, undef, "Encryption passphrase is empty") if (!defined($pass) || $pass eq '');
return (1, undef, "GnuPG passphrase may not contain newlines") if (!&valid_secret($pass));
my $gpg = &has_command('gpg') || &has_command('gpg2');
return (1, undef, "GnuPG (gpg) is not installed on the host") if (!$gpg);
my $out = $path.'.gpg';
my ($f, $o, $e) = &run_cmd(
	&sq($gpg).' --batch --yes --pinentry-mode loopback --passphrase-fd 0'.
	' --cipher-algo AES256 --symmetric --output '.&sq($out).' '.&sq($path),
	\($pass."\n"), 0);
return (1, undef, $e || $o) if ($f);
unlink($path);
chmod(0600, $out);
return (0, $out, undef);
}

# sha256_of($path) -> hex digest or undef. Uses core Digest::SHA (no shell).
sub sha256_of
{
my ($path) = @_;
my $ok = eval { require Digest::SHA; 1; };
return undef if (!$ok);
my $sha = Digest::SHA->new(256);
eval { $sha->addfile($path); };
return $@ ? undef : $sha->hexdigest;
}

# unique_basename(BASE, \%used) - ensure an output filename is unique within a
# backup set; appends _2, _3 ... before the extension on collision.
sub unique_basename
{
my ($base, $used) = @_;
if (!$used->{$base}) { $used->{$base} = 1; return $base; }
my ($stem, $ext) = $base =~ /^(.*)(\.[^.]+)$/ ? ($1, $2) : ($base, '');
my $n = 1; my $cand;
do { $n++; $cand = $stem."_".$n.$ext; } while ($used->{$cand});
$used->{$cand} = 1;
return $cand;
}

# ----------------------------------------------------------------------------
# Free space / formatting
# ----------------------------------------------------------------------------

sub free_space_mb
{
my ($dir) = @_;
my $probe = $dir;
$probe = "/" if (!-e $probe);
my ($f, $out) = &run_cmd("df -Pk ".&sq($probe), undef, 1);
return undef if ($f);
my @lines = split(/\r?\n/, $out);
return undef if (@lines < 2);
my @c = split(/\s+/, $lines[1]);
return undef if (@c < 4 || $c[3] !~ /^\d+$/);
return int($c[3] / 1024);
}

sub fmt_bytes
{
my ($n) = @_;
return '' if (!defined($n));
my @u = ('B', 'KB', 'MB', 'GB', 'TB');
my $i = 0;
while ($n >= 1024 && $i < $#u) { $n /= 1024; $i++; }
return sprintf($i ? "%.1f %s" : "%d %s", $n, $u[$i]);
}

# ----------------------------------------------------------------------------
# Backup sets & retention
# ----------------------------------------------------------------------------

our $STAMP_RE = qr/^\d{4}-\d\d-\d\d_\d{6}(?:_[A-Za-z0-9_.\-]{1,64})?$/;

sub now_stamp { return strftime("%Y-%m-%d_%H%M%S", localtime()); }

# list_backup_sets(DIR) -> @ of { name, path, mtime, bytes, files }.
sub list_backup_sets
{
my ($dir) = @_;
return () if (!$dir || !-d $dir);
opendir(my $dh, $dir) || return ();
my @names = grep { $_ =~ $STAMP_RE && !-l "$dir/$_" && -d "$dir/$_" } readdir($dh);
closedir($dh);
my @sets;
foreach my $n (@names) {
	my $path = "$dir/$n";
	my ($bytes, $files) = (0, 0);
	if (opendir(my $sd, $path)) {
		foreach my $fn (readdir($sd)) {
			next if ($fn eq '.' || $fn eq '..');
			my $fp = "$path/$fn";
			next if (!-f $fp);
			$bytes += (-s $fp) || 0;
			$files++ if ($fn !~ /^(manifest\.json|SHA256SUMS|backup\.log)$/);
			}
		closedir($sd);
		}
	push(@sets, { 'name' => $n, 'path' => $path,
		'mtime' => (stat($path))[9], 'bytes' => $bytes, 'files' => $files });
	}
return sort { $b->{'name'} cmp $a->{'name'} } @sets;   # newest first
}

# safe_delete_set(DIR, NAME) -> ($failed, $err). Refuses anything that is not a
# direct, stamp-named child directory of DIR, and never follows a symlink.
sub safe_delete_set
{
my ($dir, $name) = @_;
return (1, "Invalid backup directory") if (!&valid_abs_path($dir));
return (1, "Invalid backup set name") if ($name !~ $STAMP_RE);
my $path = "$dir/$name";
return (1, "Refusing to delete a symlinked backup set") if (-l $path);
return (1, "Backup set not found") if (!-d $path);
return (1, "Refusing to delete outside the backup directory")
	if (index($path, "$dir/") != 0 || $path =~ m!\.\.!);
&unlink_file($path);     # Webmin's recursive delete
return (-e $path) ? (1, "Could not remove $path") : (0, undef);
}

# apply_retention(DIR, COUNT, DAYS) -> (\@deleted, \@errors).
sub apply_retention
{
my ($dir, $count, $days) = @_;
my @deleted; my @errors;
my @sets = &list_backup_sets($dir);     # newest first
my %doomed;
if (defined($count) && $count =~ /^\d+$/ && $count > 0 && @sets > $count) {
	$doomed{$_->{'name'}} = 1 foreach (@sets[$count .. $#sets]);
	}
if (defined($days) && $days =~ /^\d+$/ && $days > 0) {
	my $cutoff = time() - $days * 86400;
	foreach my $s (@sets) { $doomed{$s->{'name'}} = 1 if ($s->{'mtime'} && $s->{'mtime'} < $cutoff); }
	}
foreach my $name (sort keys %doomed) {
	my ($f, $e) = &safe_delete_set($dir, $name);
	if ($f) { push(@errors, "$name: $e"); } else { push(@deleted, $name); }
	}
return (\@deleted, \@errors);
}

# ----------------------------------------------------------------------------
# rclone / cloud remotes  (identical handling to the database-backup module:
# we build the 0600 config ourselves so keys/tokens never reach argv)
# ----------------------------------------------------------------------------

sub rclone_bin { return scalar(&has_command('rclone')); }
sub rclone_installed { return &rclone_bin() ? 1 : 0; }

sub read_rclone_conf
{
my ($path) = @_;
$path = $rclone_config if (!defined($path));
my @sections;
return @sections if (!-r $path);
open(my $fh, "<", $path) || return @sections;
my $cur;
while (my $line = <$fh>) {
	$line =~ s/\r?\n$//;
	if ($line =~ /^\s*\[([^\]]+)\]\s*$/) {
		$cur = { 'name' => $1, 'kv' => {} };
		push(@sections, $cur);
		}
	elsif ($cur && $line =~ /^\s*([^=#;][^=]*?)\s*=\s*(.*)$/) {
		$cur->{'kv'}{$1} = $2;
		}
	}
close($fh);
return @sections;
}

sub list_remotes
{
my @r;
foreach my $s (&read_rclone_conf()) {
	push(@r, { 'name' => $s->{'name'}, 'type' => $s->{'kv'}{'type'} || '' });
	}
return @r;
}

# system_rclone_config() -> path of rclone's OWN default config, distinct from
# this module's config, or undef. Lets us offer to import already-set-up remotes
# ("if rclone is already detected/configured on the host").
sub system_rclone_config
{
my $bin = &rclone_bin();
if ($bin) {
	my ($f, $out) = &run_cmd(&sq($bin)." config file", undef, 1);
	if (!$f && $out =~ m!(/\S+\.conf)!) {
		my $p = $1;
		return $p if (-r $p && $p ne $rclone_config);
		}
	}
foreach my $p ("$ENV{'HOME'}/.config/rclone/rclone.conf",
	       "/root/.config/rclone/rclone.conf",
	       "$ENV{'HOME'}/.rclone.conf", "/root/.rclone.conf") {
	return $p if ($p && -r $p && $p ne $rclone_config);
	}
return undef;
}

sub system_remotes
{
my $path = &system_rclone_config();
return () if (!$path);
my @r;
foreach my $s (&read_rclone_conf($path)) {
	push(@r, { 'name' => $s->{'name'}, 'type' => $s->{'kv'}{'type'} || '' });
	}
return @r;
}

sub import_system_remote
{
my ($name) = @_;
&is_valid_id($name) || return (1, "Remote name has characters this module cannot import - copy it in via Advanced paste");
my $path = &system_rclone_config();
return (1, "No system rclone configuration was found") if (!$path);
my ($sec) = grep { $_->{'name'} eq $name } &read_rclone_conf($path);
return (1, "Remote not found in the system rclone configuration") if (!$sec);
return &save_remote($name, $sec->{'kv'});
}

sub get_remote
{
my ($name) = @_;
foreach my $s (&read_rclone_conf()) { return $s if ($s->{'name'} eq $name); }
return undef;
}

sub write_rclone_conf
{
my ($sections) = @_;
&ensure_dir($module_config_directory);
open(my $fh, ">", $rclone_config) || return (1, "Could not write rclone config");
chmod(0600, $rclone_config);
foreach my $s (@$sections) {
	print $fh "[".$s->{'name'}."]\n";
	foreach my $k (sort keys %{$s->{'kv'}}) {
		print $fh $k." = ".$s->{'kv'}{$k}."\n";
		}
	print $fh "\n";
	}
close($fh);
return (0, undef);
}

sub save_remote
{
my ($name, $kv) = @_;
&is_valid_id($name) || return (1, "Invalid remote name");
foreach my $v (values %$kv) {
	return (1, "Config values may not contain newlines") if (defined($v) && $v =~ /[\r\n]/);
	}
my @sections = grep { $_->{'name'} ne $name } &read_rclone_conf();
push(@sections, { 'name' => $name, 'kv' => $kv });
return &write_rclone_conf(\@sections);
}

sub delete_remote
{
my ($name) = @_;
&is_valid_id($name) || return (1, "Invalid remote name");
my @sections = grep { $_->{'name'} ne $name } &read_rclone_conf();
return &write_rclone_conf(\@sections);
}

sub rclone_run
{
my ($args, $safe) = @_;
my $bin = &rclone_bin() || return (1, "rclone is not installed on the host");
my ($f, $o, $e) = &run_cmd(
	&sq($bin).' --config '.&sq($rclone_config).' '.$args, undef, $safe);
return ($f, ($o || '').($e || ''));
}

sub test_remote
{
my ($name) = @_;
&is_valid_id($name) || return (1, "Invalid remote name");
return &rclone_run('lsd '.&sq($name.':'), 1);
}

# rclone_upload(SETDIR, STAMP, NAME, BASE, MODE) -> ($failed, $output).
# Uploads the whole backup set (every domain .zip) into remote:BASE/STAMP, i.e.
# rclone "creates another folder and sends all of them".
sub rclone_upload
{
my ($setdir, $stamp, $name, $base, $mode) = @_;
&is_valid_id($name) || return (1, "Invalid remote name");
&valid_remote_path($base) || return (1, "Invalid remote base path");
return (1, "Invalid local set directory") if (!-d $setdir);
$mode = ($mode && $mode eq 'sync') ? 'sync' : 'copy';
my $dest = $name.':'.($base ne '' ? $base.'/' : '').$stamp;
if ($mode eq 'sync') {
	my $parent = $setdir; $parent =~ s!/[^/]+/?$!!;
	my $rbase = $name.':'.($base ne '' ? $base : '');
	return &rclone_run('sync '.&sq($parent).' '.&sq($rbase).' --stats-one-line', 0);
	}
return &rclone_run('copy '.&sq($setdir).' '.&sq($dest).' --stats-one-line', 0);
}

# ----------------------------------------------------------------------------
# The backup engine
# ----------------------------------------------------------------------------

# run_backup(\%job) -> ($failed, \%result)
#   job keys:
#     sites         => [ paths... ] | [ '_all_' ]   (web-roots to archive)
#     dir           => destination directory (default: $config{backup_dir})
#     label         => optional suffix for the set directory name
#     level         => zip compression level 0-9
#     encrypt       => 0/1            passphrase => string
#     checksum      => 0/1
#     remotes       => [ names ]      remote_mode => copy|sync   remote_base => path
#     retain_count  => int           retain_days => int
#     free_space_mb => int
#   result: { ok, stamp, setdir, items=>[...], deleted=>[...], uploads=>[...], log }
sub run_backup
{
my ($job) = @_;
my @log;
my $say = sub { push(@log, strftime("%H:%M:%S", localtime())." ".$_[0]); };

my $dir = $job->{'dir'} || $config{'backup_dir'};
&valid_abs_path($dir) || return (1, { 'log' => "Invalid backup directory: ".($dir||'') });
&ensure_dir($dir, 0700);

# Free-space guard.
my $need = defined($job->{'free_space_mb'}) ? $job->{'free_space_mb'} : $config{'free_space_mb'};
if ($need && $need =~ /^\d+$/) {
	my $have = &free_space_mb($dir);
	if (defined($have) && $have < $need) {
		return (1, { 'log' => "Aborting: only ${have}MB free in $dir (need ${need}MB)" });
		}
	}

if (!&zip_installed()) {
	return (1, { 'log' => "Aborting: the 'zip' tool is not installed on the host" });
	}

# Resolve the list of web-roots to archive.
my @reqs = @{$job->{'sites'} || []};
my @sites;
if (@reqs == 1 && $reqs[0] eq '_all_') {
	@sites = &detect_sites();
	}
else {
	my %known = map { $_->{'path'} => $_ } &detect_sites();
	foreach my $rp (@reqs) {
		next if (!defined($rp) || $rp eq '');
		(my $q = $rp) =~ s!/+$!!;
		if ($known{$q}) {
			push(@sites, $known{$q});
			}
		elsif (&is_known_site($q)) {
			# admin-configured extra path not in the glob set
			my ($d, $t) = &label_from_path($q);
			push(@sites, { 'path' => $q, 'domain' => $d, 'type' => $t,
				       'home' => ($q =~ s!/public_html$!!r) });
			}
		else {
			$say->("Skipping unknown or unsafe path: ".(defined($rp)?$rp:'?'));
			}
		}
	}
if (!@sites) { return (1, { 'log' => join("\n", @log)."\nNothing to back up." }); }

my $stamp = &now_stamp();
$stamp .= "_".&safe_filename($job->{'label'}) if (defined($job->{'label'}) && $job->{'label'} ne '');
my $setdir = "$dir/$stamp";
&make_dir($setdir, 0700);
chmod(0700, $setdir);
$say->("Backup set: $setdir");

my $level = defined($job->{'level'}) ? $job->{'level'} : $config{'zip_level'};
my $sums  = (defined($job->{'checksum'}) ? $job->{'checksum'} : $config{'checksum'}) ? 1 : 0;
my $enc   = $job->{'encrypt'} ? 1 : 0;

my @items; my $failures = 0; my %used_names;
foreach my $s (@sites) {
	my $path   = $s->{'path'};
	my $domain = $s->{'domain'};
	my $shown  = $domain.($s->{'type'} eq 'subdomain' ? " (sub-domain)" : "");

	if (!-d $path) {
		$say->("[$domain] FAILED: web-root no longer exists ($path)");
		$failures++;
		push(@items, { domain => $domain, path => $path, ok => 0, error => "missing" });
		next;
		}
	if (!&dir_has_entries($path)) {
		$say->("[$domain] skipped: web-root is empty ($path)");
		push(@items, { domain => $domain, path => $path, ok => 1, empty => 1,
			       file => undef, bytes => 0 });
		next;
		}

	my $base = &unique_basename(&safe_filename($domain).".zip", \%used_names);
	my $out  = "$setdir/$base";
	my ($zf, $ze) = &zip_dir($path, $out, $level);
	if ($zf || !-f $out) {
		$say->("[$domain] FAILED to archive: ".&trim_err($ze));
		unlink($out) if (-e $out);
		$failures++;
		push(@items, { domain => $domain, path => $path, ok => 0, error => &trim_err($ze) });
		next;
		}
	chmod(0600, $out);

	if ($enc) {
		my ($ef, $epath, $eerr) = &encrypt_file($out, $job->{'passphrase'});
		if ($ef) {
			unlink($out);
			$say->("[$domain] encryption failed: ".&trim_err($eerr));
			$failures++;
			push(@items, { domain => $domain, path => $path, ok => 0, error => &trim_err($eerr) });
			next;
			}
		$out = $epath; $base = &relname($out, $setdir);
		}

	my $bytes = (-s $out) || 0;
	my $sha = $sums ? &sha256_of($out) : undef;
	$say->("[$shown] -> ".&relname($out, $setdir)." (".&fmt_bytes($bytes).")");
	push(@items, { domain => $domain, type => $s->{'type'}, path => $path,
		file => &relname($out, $setdir), bytes => $bytes, sha256 => $sha, ok => 1 });
	}

# Write SHA256SUMS + manifest.
if ($sums) {
	open(my $sfh, ">", "$setdir/SHA256SUMS");
	foreach my $it (@items) { next if (!$it->{'ok'} || !$it->{'sha256'});
		print $sfh $it->{'sha256'}."  ".$it->{'file'}."\n"; }
	close($sfh); chmod(0600, "$setdir/SHA256SUMS");
	}
&write_manifest($setdir, $stamp, \@items, $job);

# Cloud upload - one folder per set, all the domain zips together.
my @uploads;
my @remotes = @{$job->{'remotes'} || []};
@remotes = ($config{'default_remote'}) if (!@remotes && $config{'default_remote'});
foreach my $rname (@remotes) {
	next if (!defined($rname) || $rname eq '');
	$say->("Uploading to remote '$rname'...");
	my ($uf, $uo) = &rclone_upload($setdir, $stamp, $rname,
		(defined($job->{'remote_base'}) ? $job->{'remote_base'} : $config{'remote_base'}),
		$job->{'remote_mode'} || $config{'remote_mode'});
	if ($uf) { $say->("Upload to '$rname' FAILED: ".&trim_err($uo)); $failures++; }
	else { $say->("Upload to '$rname' complete"); }
	push(@uploads, { remote => $rname, ok => $uf ? 0 : 1, output => &trim_err($uo) });
	}

# Retention.
my $rc = defined($job->{'retain_count'}) ? $job->{'retain_count'} : $config{'retain_count'};
my $rd = defined($job->{'retain_days'})  ? $job->{'retain_days'}  : $config{'retain_days'};
my ($deleted, $rerr) = &apply_retention($dir, $rc, $rd);
$say->("Retention removed ".scalar(@$deleted)." old set(s)") if (@$deleted);
$say->("Retention error: $_") foreach (@$rerr);
$failures++ if (@$rerr);

my $ok = ($failures == 0 && grep { $_->{'ok'} } @items) ? 1 : 0;
$say->($ok ? "Backup completed successfully" :
	($failures ? "Backup completed with $failures error(s)" : "Nothing was backed up"));

my $logtext = join("\n", @log)."\n";
return (($failures ? 1 : 0), {
	'ok' => $ok, 'stamp' => $stamp, 'setdir' => $setdir,
	'items' => \@items, 'deleted' => $deleted, 'uploads' => \@uploads, 'log' => $logtext });
}

sub trim_err
{
my ($e) = @_;
$e = '' if (!defined($e));
$e =~ s/\s+/ /g; $e =~ s/^\s+|\s+$//g;
$e = substr($e, 0, 500)."..." if (length($e) > 500);
return $e eq '' ? "(no error output)" : $e;
}

sub relname { my ($p, $d) = @_; (my $r = $p) =~ s!^\Q$d\E/!!; return $r; }

sub write_manifest
{
my ($setdir, $stamp, $items, $job) = @_;
return if (!$have_json);
my %m = (
	'module'    => 'filebackup',
	'created'   => $stamp,
	'host'      => &get_system_hostname(),
	'format'    => 'zip',
	'encrypted' => ($job->{'encrypt'} ? JSON::PP::true() : JSON::PP::false()),
	'items'     => $items,
	);
my $f = "$setdir/manifest.json";
open(my $fh, ">", $f) || return;
print $fh JSON::PP->new->pretty->canonical->encode(\%m);
close($fh);
chmod(0600, $f);
}

# ----------------------------------------------------------------------------
# Restore (extract a domain .zip back into a web-root)
# ----------------------------------------------------------------------------

# restore_site($file, $target, \%opts) -> ($failed, $message)
#   $file   - absolute path of a .zip (or .zip.gpg) inside the backup directory
#   $target - the destination web-root (must be a known site / extra path)
#   opts    - { passphrase => ..., clean => 0/1 }
sub restore_site
{
my ($file, $target, $opts) = @_;
$opts ||= {};
&valid_abs_path($file) || return (1, "Invalid backup file path");
return (1, "Backup file not found") if (!-r $file);
# Confine the source to the configured backup directory.
my $bdir = $config{'backup_dir'};
index($file, $bdir."/") == 0 || return (1, "Backup file must be inside the backup directory");
# The destination must be a web-root discovery reports, or an admin extra path.
&is_known_site($target) || return (1, "Target is not a recognised web-root");
return (1, "Target web-root does not exist") if (!-d $target);
return (1, "Refusing to restore through a symlinked web-root") if (-l $target);
my $unzip = &has_command('unzip') || return (1, "unzip is not installed on the host");

my @cleanup;
my $work = $file;

# Decrypt first if needed.
if ($file =~ /\.gpg$/) {
	my $pass = $opts->{'passphrase'};
	return (1, "This backup is encrypted - a passphrase is required") if (!defined($pass) || $pass eq '');
	my $gpg = &has_command('gpg') || &has_command('gpg2');
	return (1, "GnuPG is not installed") if (!$gpg);
	my $tmp = &transname();
	my ($f, $o, $e) = &run_cmd(
		&sq($gpg).' --batch --yes --pinentry-mode loopback --passphrase-fd 0 -o '.&sq($tmp).' -d '.&sq($file),
		\($pass."\n"), 0);
	if ($f) { unlink(@cleanup); return (1, &trim_err($e || $o)); }
	$work = $tmp; push(@cleanup, $tmp);
	}

# Optionally wipe the web-root's CONTENTS first (never the directory itself, and
# never following a symlink out of it). Off by default - extraction overwrites.
if ($opts->{'clean'}) {
	if (opendir(my $dh, $target)) {
		my @kids = grep { $_ ne '.' && $_ ne '..' } readdir($dh);
		closedir($dh);
		foreach my $k (@kids) { &unlink_file("$target/$k"); }
		}
	}

# -o overwrite without prompting, -q quiet, -d target directory.
my ($f, $o, $e) = &run_cmd(
	&sq($unzip).' -o -q '.&sq($work).' -d '.&sq($target), undef, 0);
unlink(@cleanup);
return ($f, &trim_err($e || $o));
}

# ----------------------------------------------------------------------------
# Schedules (stored in $schedules_dir) + cron integration
# ----------------------------------------------------------------------------

sub schedule_file { return "$schedules_dir/".$_[0]; }

sub list_schedules
{
&ensure_dir($schedules_dir);
my @out;
opendir(my $dh, $schedules_dir) || return ();
my @ids = grep { &is_valid_id($_) && -f "$schedules_dir/$_" } readdir($dh);
closedir($dh);
foreach my $id (sort @ids) { my $s = &get_schedule($id); push(@out, $s) if ($s); }
return @out;
}

sub get_schedule
{
my ($id) = @_;
return undef if (!&is_valid_id($id));
my $f = &schedule_file($id);
return undef if (!-r $f);
my %s; &read_file($f, \%s); $s{'id'} = $id;
return \%s;
}

sub save_schedule
{
my ($s) = @_;
&is_valid_id($s->{'id'}) || return (1, "Invalid schedule id");
&ensure_dir($schedules_dir);
my $f = &schedule_file($s->{'id'});
my %store = %$s; delete $store{'id'};
&scrub_record(\%store);
&write_file($f, \%store);
chmod(0600, $f);
return (0, undef);
}

sub delete_schedule
{
my ($id) = @_;
&is_valid_id($id) || return (1, "Invalid schedule id");
&remove_cron($id);
my $f = &schedule_file($id);
unlink($f) if (-e $f);
return (0, undef);
}

# schedule_to_job(\%s) -> a \%job for &run_backup, filling unset fields from the
# module configuration. A schedule storing "_all_" backs up every web-root that
# exists AT RUN TIME, so domains added later are picked up automatically.
sub schedule_to_job
{
my ($s) = @_;
my @sites;
if ($s->{'all_sites'}) {
	@sites = ('_all_');
	}
else {
	@sites = grep { $_ ne '' } split(/\t/, $s->{'sites'} || '');
	@sites = ('_all_') if (!@sites);
	}
my $orblank = sub { my ($v, $def) = @_; (defined($v) && $v ne '') ? $v : $def; };
return {
	'sites'        => \@sites,
	'dir'          => $s->{'dir'} || $config{'backup_dir'},
	'label'        => $s->{'id'},
	'level'        => &$orblank($s->{'level'}, $config{'zip_level'}),
	'encrypt'      => $s->{'encrypt'} ? 1 : 0,
	'passphrase'   => $s->{'passphrase'},
	'checksum'     => $config{'checksum'},
	'remotes'      => [ grep { $_ ne '' } split(/\t/, $s->{'remotes'} || '') ],
	'remote_mode'  => $s->{'remote_mode'} || $config{'remote_mode'},
	'remote_base'  => $config{'remote_base'},
	'retain_count' => &$orblank($s->{'retain_count'}, $config{'retain_count'}),
	'retain_days'  => &$orblank($s->{'retain_days'}, $config{'retain_days'}),
	};
}

sub cron_available { return &foreign_available("cron") ? 1 : 0; }

sub cron_wrapper
{
&foreign_require("cron");
my $path = "$module_config_directory/filebackup-cron.pl";
&cron::create_wrapper($path, $module_name, "filebackup-run.pl");
return $path;
}

sub install_cron
{
my ($id, $timing) = @_;
return (1, "Cron module is not available") if (!&cron_available());
&is_valid_id($id) || return (1, "Invalid schedule id");
&foreign_require("cron");
&remove_cron($id);
my $wrapper = &cron_wrapper();
my %job = (
	'user'     => 'root',
	'active'   => 1,
	'command'  => $wrapper." ".$id,
	'mins'     => defined($timing->{'mins'})     ? $timing->{'mins'}     : 0,
	'hours'    => defined($timing->{'hours'})    ? $timing->{'hours'}    : 3,
	'days'     => defined($timing->{'days'})     ? $timing->{'days'}     : '*',
	'months'   => defined($timing->{'months'})   ? $timing->{'months'}   : '*',
	'weekdays' => defined($timing->{'weekdays'}) ? $timing->{'weekdays'} : '*',
	);
&cron::create_cron_job(\%job);
return (0, undef);
}

sub remove_cron
{
my ($id) = @_;
return if (!&cron_available());
&foreign_require("cron");
my $wrapper = "$module_config_directory/filebackup-cron.pl";
my @jobs = &cron::list_cron_jobs();
foreach my $j (reverse @jobs) {
	next if (!defined($j->{'command'}));
	if ($j->{'command'} eq "$wrapper $id" ||
	    $j->{'command'} =~ /\Q$wrapper\E\s+\Q$id\E\s*$/) {
		&cron::delete_cron_job($j);
		}
	}
}

# ----------------------------------------------------------------------------
# Job logs
# ----------------------------------------------------------------------------

sub write_job_log
{
my ($tag, $text) = @_;
&ensure_dir($logs_dir);
$tag = &safe_filename($tag || 'backup');
my $f = "$logs_dir/$tag-".&now_stamp().".log";
open(my $fh, ">", $f) || return undef;
chmod(0600, $f);
print $fh $text;
close($fh);
return $f;
}

sub list_job_logs
{
&ensure_dir($logs_dir);
opendir(my $dh, $logs_dir) || return ();
my @f = grep { /\.log$/ && -f "$logs_dir/$_" } readdir($dh);
closedir($dh);
return map { "$logs_dir/$_" } sort { $b cmp $a } @f;
}

# ----------------------------------------------------------------------------
# Shared UI helpers
# ----------------------------------------------------------------------------

# bulk_select_links(FORMID, FIELD) - "select all / invert" links scoped to a
# specific form by id. Both arguments are module constants.
sub bulk_select_links
{
my ($formid, $field) = @_;
my $loop = "var f=document.getElementById('$formid');if(f){for(var i=0;i<f.elements.length;i++){if(f.elements[i].name=='$field')";
return "<a href='#' onclick=\"".$loop."f.elements[i].checked=true;}}return false;\">".
		($text{'select_all'} || 'Select all')."</a> | ".
	"<a href='#' onclick=\"".$loop."f.elements[i].checked=!f.elements[i].checked;}}return false;\">".
		($text{'select_invert'} || 'Invert selection')."</a>";
}

# ----------------------------------------------------------------------------
# Confirmation secret stash (a destructive action shows a confirm page; the
# passphrase is never reflected into that HTML - only an opaque token travels).
# ----------------------------------------------------------------------------

sub random_token
{
my $t = '';
if (open(my $u, "<", "/dev/urandom")) {
	binmode($u); my $b = ''; read($u, $b, 16); close($u);
	$t = unpack("H*", $b);
	}
$t = sprintf("%08x%08x%08x", time(), $$, int(rand(0xffffffff))) if (length($t) < 16);
return $t;
}

sub stash_secret
{
my ($val) = @_;
return '' if (!defined($val) || $val eq '');
&ensure_dir($stash_dir, 0700);
if (opendir(my $dh, $stash_dir)) {
	my $cut = time() - 3600;
	foreach my $f (readdir($dh)) {
		next if ($f !~ /^[0-9a-f]{16,64}$/);
		my $m = (stat("$stash_dir/$f"))[9];
		unlink("$stash_dir/$f") if (defined($m) && $m < $cut);
		}
	closedir($dh);
	}
my $token = &random_token();
my $f = "$stash_dir/$token";
open(my $fh, ">", $f) || return '';
chmod(0600, $f);
print $fh $val;
close($fh);
return $token;
}

sub unstash_secret
{
my ($token) = @_;
return undef if (!defined($token) || $token !~ /^[0-9a-f]{16,64}$/);
my $f = "$stash_dir/$token";
return undef if (!-r $f);
my $val = &read_file_contents($f);
unlink($f);
return $val;
}

# ----------------------------------------------------------------------------
# ACL helpers
# ----------------------------------------------------------------------------

sub can
{
my ($key) = @_;
our %access;
%access = &get_module_acl() if (!%access);
return $access{$key} ? 1 : 0;
}

sub require_acl
{
my ($key) = @_;
&can($key) || &error($text{'err_noperm'} || "You are not permitted to perform this action");
}

1;
