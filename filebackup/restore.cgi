#!/usr/bin/perl
# restore.cgi - extract a domain .zip back into a web-root (public_html).

require './filebackup-lib.pl';
&ReadParse();

our (%config, %text, %in, %access);
%access = &get_module_acl();
&can('restore') || &error($text{'err_noperm'});

&ui_print_header(undef, $text{'restore_title'}, "");

print &ui_alert_box(&html_escape($in{'msg'}), 'success') if ($in{'msg'});
print &ui_alert_box(&html_escape($in{'err'}), 'danger') if ($in{'err'});

if (!&unzip_installed()) {
	print &ui_alert_box($text{'restore_nounzip'}, 'danger');
	&ui_print_footer("index.cgi", $text{'index_return'});
	exit;
	}

my @sites = &detect_sites();
if (!@sites) {
	print &ui_alert_box($text{'quick_nosites'}, 'info');
	&ui_print_footer("index.cgi", $text{'index_return'});
	exit;
	}

# Build a list of available backup files (value = absolute path).
my $dir = $config{'backup_dir'};
my @fileopts;
foreach my $s (&list_backup_sets($dir)) {
	opendir(my $dh, $s->{'path'}) || next;
	foreach my $fn (sort readdir($dh)) {
		next if ($fn !~ /^[A-Za-z0-9]/);
		next if ($fn =~ /^(SHA256SUMS|manifest\.json|backup\.log)$/);
		next if (!-f "$s->{'path'}/$fn");
		push(@fileopts, [ "$s->{'path'}/$fn", "$s->{'name'} / $fn" ]);
		}
	closedir($dh);
	}

print &ui_alert_box($text{'restore_warning'}, 'warn');

print &ui_form_start("act.cgi", "post");
print &ui_hidden("c", "restore");
print &ui_table_start($text{'restore_heading'}, undef, 2);

if (@fileopts) {
	print &ui_table_row($text{'restore_file'},
		&ui_select("file", ($in{'file'} || ""), \@fileopts, 1, 0, 0, 0,
			"style='max-width:40em'"));
	}
else {
	print &ui_table_row($text{'restore_file'},
		&ui_textbox("file", ($in{'file'} || ""), 60)."<br>".
		"<small>".$text{'restore_file_hint'}."</small>");
	}

# Target web-root: only discovery-known sites are selectable (security gate).
print &ui_table_row($text{'restore_target'},
	&ui_select("target", "",
		[ map { [ $_->{'path'}, $_->{'domain'}." - ".$_->{'path'} ] } @sites ], 1, 0, 0, 0,
		"style='max-width:40em'")."<br>".
	"<small>".$text{'restore_target_hint'}."</small>");

print &ui_table_row($text{'restore_clean'},
	&ui_yesno_radio("clean", 0)."<br>".
	"<small>".$text{'restore_clean_hint'}."</small>");

print &ui_table_row($text{'restore_passphrase'},
	&ui_password("passphrase", "", 30)."<br>".
	"<small>".$text{'restore_passphrase_hint'}."</small>");

print &ui_table_end();
print &ui_form_end([ [ undef, $text{'restore_button'} ] ]);

&ui_print_footer("index.cgi", $text{'index_return'}, "browse.cgi", $text{'nav_browse'});
print "<script type='text/javascript'>if (window.viewer_init) { viewer_init() }</script>";
