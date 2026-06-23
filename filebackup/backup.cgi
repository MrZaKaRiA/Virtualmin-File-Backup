#!/usr/bin/perl
# backup.cgi - choose which web-roots to archive, where, how, and to which cloud
# remote. Each selected domain/sub-domain becomes its own .zip.

require './filebackup-lib.pl';
&ReadParse();

our (%config, %text, %in, %access);
%access = &get_module_acl();
&can('backup') || &error($text{'err_noperm'});

&ui_print_header(undef, $text{'backup_title'}, "");

print &ui_alert_box(&html_escape($in{'msg'}), 'success') if ($in{'msg'});
print &ui_alert_box(&html_escape($in{'err'}), 'danger') if ($in{'err'});

if (!&zip_installed()) {
	print &ui_alert_box($text{'dash_nozip'}, 'danger');
	&ui_print_footer("index.cgi", $text{'index_return'});
	exit;
	}

my @sites = &detect_sites();
if (!@sites) {
	print &ui_alert_box($text{'quick_nosites'}, 'info');
	&ui_print_footer("index.cgi", $text{'index_return'});
	exit;
	}

print &ui_form_start("act.cgi", "post", undef, "id='bform'");
print &ui_hidden("c", "run_backup");

# ---- Web-roots to back up --------------------------------------------------
print &ui_subheading($text{'backup_what'});
print "<p>".$text{'backup_what_hint'}."</p>";
print &bulk_select_links('bform', 's')."<br>\n";
print &ui_columns_start([ "", $text{'site_domain'}, $text{'site_type'},
	$text{'site_path'}, $text{'site_size'} ], 100);
foreach my $s (@sites) {
	my $kb = &dir_size_kb($s->{'path'});
	print &ui_checked_columns_row([
		&html_escape($s->{'domain'}),
		$s->{'type'} eq 'subdomain' ? $text{'site_sub'} : $text{'site_dom'},
		"<tt>".&html_escape($s->{'path'})."</tt>",
		defined($kb) ? &fmt_bytes($kb * 1024) : "?",
		], undef, "s", $s->{'path'}, 1);
	}
print &ui_columns_end();

# ---- Destination & options -------------------------------------------------
print &ui_table_start($text{'backup_opts'}, undef, 2);

print &ui_table_row($text{'opt_dir'},
	&ui_textbox("dir", $config{'backup_dir'}, 50)." ".&file_chooser_button("dir", 1));

print &ui_table_row($text{'opt_level'},
	&ui_textbox("level", $config{'zip_level'}, 3)." ".$text{'opt_level_hint'});

print &ui_table_row($text{'opt_retain_count'},
	&ui_textbox("retain_count", $config{'retain_count'}, 5)." ".$text{'opt_sets'});
print &ui_table_row($text{'opt_retain_days'},
	&ui_textbox("retain_days", $config{'retain_days'}, 5)." ".$text{'opt_days'});

# Encryption.
print &ui_table_row($text{'opt_encrypt'},
	&ui_yesno_radio("encrypt", $config{'encrypt'} ? 1 : 0)." ".
	$text{'opt_passphrase'}." ".&ui_password("passphrase", "", 25));

# Cloud upload.
my @remotes = &list_remotes();
if (@remotes) {
	print &ui_table_row($text{'opt_remote'},
		&ui_select("remote", [ grep { $_ ne '' } ($config{'default_remote'}) ],
			[ map { [ $_->{'name'}, $_->{'name'}." (".$_->{'type'}.")" ] } @remotes ],
			3, 1, 0));
	print &ui_table_row($text{'opt_remote_mode'},
		&ui_select("remote_mode", $config{'remote_mode'},
			[ [ "copy", $text{'opt_mode_copy'} ], [ "sync", $text{'opt_mode_sync'} ] ]));
	}
else {
	print &ui_table_row($text{'opt_remote'},
		&ui_link("remotes.cgi", $text{'opt_remote_add'}));
	}
print &ui_table_end();

print &ui_form_end([ [ undef, $text{'backup_run'} ] ]);

&ui_print_footer("index.cgi", $text{'index_return'});
print "<script type='text/javascript'>if (window.viewer_init) { viewer_init() }</script>";
