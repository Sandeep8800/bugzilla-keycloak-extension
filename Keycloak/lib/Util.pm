# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak::Util;

use 5.14.0;
use strict;
use warnings;

use Bugzilla;
use Bugzilla::Constants;
use Bugzilla::Util qw(correct_urlbase url_quote trick_taint);
use Digest::SHA qw(sha256_hex);
use MIME::Base64 qw(encode_base64 decode_base64);

use base qw(Exporter);
our @EXPORT_OK = qw(
    get_keycloak_param
    get_callback_url
    generate_state_token
    verify_state_token
    sanitize_url
);

sub get_keycloak_param {
    my ($name, $default) = @_;
    my $val = Bugzilla->params->{$name};
    return (defined $val && $val ne '') ? $val : $default;
}

sub get_callback_url {
    my ($protocol) = @_;
    my $base = correct_urlbase();
    $base =~ s{/$}{};
    my $url = "$base/keycloak_callback.cgi";
    if ($protocol) {
        $url .= "?protocol=$protocol";
    }
    return $url;
}

sub generate_state_token {
    my ($extra) = @_;
    $extra ||= '';

    # Cryptographically secure randomness from /dev/urandom when available, with time XOR fallback
    my $bytes = '';
    if (open(my $fh, '<:raw', '/dev/urandom')) {
        read($fh, $bytes, 16);
        close $fh;
    }
    if (length($bytes) != 16) {
        $bytes = pack('C*', map { int(rand(256)) ^ ((time() >> ($_%4)) & 0xFF) } 1..16);
    }
    my $random = unpack('H*', $bytes);
    my $time = time();
    my $secret = Bugzilla->localconfig->{site_wide_secret};
    die "Security error: site_wide_secret is missing in localconfig" unless $secret;
    my $hash = sha256_hex("$random:$time:$extra:$secret");
    return "$random.$time.$hash";
}

sub verify_state_token {
    my ($token, $extra, $max_age) = @_;
    return 0 unless defined $token && $token =~ /^([a-f0-9]{32})\.(\d+)\.([a-f0-9]{64})$/;
    my ($random, $time, $hash) = ($1, $2, $3);
    $extra ||= '';
    $max_age ||= 900; # 15 minutes default validity

    if (abs(time() - $time) > $max_age) {
        return 0; # Expired
    }

    my $secret = Bugzilla->localconfig->{site_wide_secret};
    return 0 unless $secret;
    my $expected = sha256_hex("$random:$time:$extra:$secret");

    # Constant-time comparison to prevent timing attacks
    return 0 if length($hash) != length($expected);
    my $diff = 0;
    for (my $i = 0; $i < length($hash); $i++) {
        $diff |= ord(substr($hash, $i, 1)) ^ ord(substr($expected, $i, 1));
    }
    return ($diff == 0) ? 1 : 0;
}

sub sanitize_url {
    my ($url) = @_;
    return 'index.cgi' unless defined $url;
    trick_taint($url);

    # Strip leading/trailing control characters and whitespace
    $url =~ s/^\s+|\s+$//g;

    # Reject protocol-relative URLs, directory traversals, backslashes, and control chars
    if ($url =~ m{^//} || $url =~ m{\\} || $url =~ m{^/[\\/]} || $url =~ m{[\r\n\x00-\x1f]}) {
        return 'index.cgi';
    }

    # Avoid open redirects: must match exact correct_urlbase or strict relative path
    my $urlbase = correct_urlbase();
    if ($url =~ m{^https?://}i) {
        return $url if index($url, $urlbase) == 0;
        return 'index.cgi';
    }

    # Strict allowlist for relative paths: must be alphanumeric script or relative path
    if ($url =~ m{^/([a-zA-Z0-9._~/-]*(\?[a-zA-Z0-9._~=&%-]*)?)?$} || $url =~ m{^[a-zA-Z0-9._-]+\.cgi(\?.*)?$}) {
        return $url;
    }
    return 'index.cgi';
}

1;
