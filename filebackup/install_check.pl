# install_check.pl
# Lets Webmin auto-detect whether this module is usable on the host.

do './filebackup-lib.pl';

# is_installed(mode) - return 2 when the host can produce zip backups (the "zip"
# tool is present) OR at least one public_html web-root is discoverable. Webmin
# uses this when refreshing modules.
sub is_installed
{
my ($mode) = @_;
return 2 if (&has_command("zip"));
my @sites = &detect_sites();
return 2 if (@sites);
return 0;
}

1;
