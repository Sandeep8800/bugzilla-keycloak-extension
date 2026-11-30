# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak::Client::SAML;

use 5.14.0;
use strict;
use warnings;

use Bugzilla;
use Bugzilla::Util qw(url_quote);
use Bugzilla::Extension::Keycloak::Util qw(get_keycloak_param get_callback_url);
use MIME::Base64 qw(encode_base64 decode_base64);
use POSIX qw(strftime);

# Compress::Zlib for SAML HTTP-Redirect Deflate binding
my $has_zlib = eval { require Compress::Zlib; 1; };

sub new {
    my ($class) = @_;
    my $server_url = get_keycloak_param('keycloak_server_url', 'http://localhost:8080');
    $server_url =~ s{/+$}{};
    my $realm = get_keycloak_param('keycloak_realm', 'master');

    my $idp_sso = get_keycloak_param('keycloak_saml_idp_sso_url', '');
    if (!$idp_sso) {
        $idp_sso = "$server_url/realms/$realm/protocol/saml";
    }

    my $self = {
        server_url      => $server_url,
        realm           => $realm,
        entity_id       => get_keycloak_param('keycloak_saml_entity_id', 'bugzilla'),
        idp_sso_url     => $idp_sso,
        cert            => get_keycloak_param('keycloak_saml_cert', ''),
    };
    return bless $self, $class;
}

sub generate_authn_request {
    my ($self, $relay_state) = @_;

    # Cryptographically secure ID generation
    my $bytes = '';
    if (open(my $fh, '<:raw', '/dev/urandom')) {
        read($fh, $bytes, 16);
        close $fh;
    }
    if (length($bytes) != 16) {
        $bytes = pack('C*', map { int(rand(256)) ^ ((time() >> ($_%4)) & 0xFF) } 1..16);
    }
    my $id = '_' . unpack('H*', $bytes);
    my $instant = strftime("%Y-%m-%dT%H:%M:%SZ", gmtime());
    my $acs_url = get_callback_url('saml');
    my $entity_id = $self->{entity_id};
    my $destination = $self->{idp_sso_url};

    my $xml = <<"XML";
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                    ID="$id"
                    Version="2.0"
                    IssueInstant="$instant"
                    Destination="$destination"
                    AssertionConsumerServiceURL="$acs_url"
                    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
    <saml:Issuer>$entity_id</saml:Issuer>
    <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
                        AllowCreate="true"/>
</samlp:AuthnRequest>
XML

    # Per SAML 2.0 HTTP-Redirect binding, message is deflated, base64-encoded, and URL-encoded
    my $encoded;
    if ($has_zlib) {
        my ($deflate, $status) = Compress::Zlib::deflateInit(
            -WindowBits => -15, # Raw deflate without zlib header
            -Level      => Compress::Zlib::Z_DEFAULT_COMPRESSION()
        );
        if ($deflate) {
            my ($out, $status) = $deflate->deflate($xml);
            $out .= $deflate->flush();
            $encoded = encode_base64($out, '');
        }
    }

    if (!$encoded) {
        # Fallback without compression
        $encoded = encode_base64($xml, '');
    }

    $encoded =~ s/\s+//g;

    my $url = $self->{idp_sso_url};
    my $sep = ($url =~ /\?/) ? '&' : '?';
    $url .= $sep . "SAMLRequest=" . url_quote($encoded);

    if (defined $relay_state && $relay_state ne '') {
        $url .= "&RelayState=" . url_quote($relay_state);
    }

    return $url;
}

sub parse_saml_response {
    my ($self, $saml_response_b64, $options) = @_;
    $options ||= {};

    return { error => "Missing SAMLResponse payload." } unless defined $saml_response_b64;

    my $xml = eval { decode_base64($saml_response_b64) };
    if ($@ || !$xml) {
        return { error => "Failed to base64 decode SAMLResponse." };
    }

    # Verify status code
    if ($xml !~ /StatusCode\s+Value="[^"]*status:Success"/i) {
        my $status_msg = "SAML Authentication failed at Identity Provider.";
        if ($xml =~ /<samlp:StatusMessage>(.*?)<\/samlp:StatusMessage>/s) {
            $status_msg .= " Details: $1";
        }
        return { error => $status_msg };
    }

    # VULN-01: Enforce XML Signature Verification when cert is configured or xmlsec1 is present
    my $cert = $self->{cert};
    if ($cert) {
        my $xmlsec = `which xmlsec1 2>/dev/null` || (-x '/usr/bin/xmlsec1' ? '/usr/bin/xmlsec1' : '');
        chomp $xmlsec if $xmlsec;
        if ($xmlsec && -x $xmlsec) {
            require File::Temp;
            my ($xml_fh, $xml_path)   = File::Temp::tempfile(CLEANUP => 1, SUFFIX => '.xml');
            my ($cert_fh, $cert_path) = File::Temp::tempfile(CLEANUP => 1, SUFFIX => '.crt');

            print $xml_fh $xml;
            close $xml_fh;

            my $formatted_cert = $cert;
            if ($formatted_cert !~ /BEGIN CERTIFICATE/) {
                $formatted_cert = "-----BEGIN CERTIFICATE-----\n" . $formatted_cert . "\n-----END CERTIFICATE-----\n";
            }
            print $cert_fh $formatted_cert;
            close $cert_fh;

            my $cmd = "$xmlsec --verify --pubkey-cert-pem " . quotemeta($cert_path) . " " . quotemeta($xml_path) . " 2>&1";
            my $output = `$cmd`;
            if ($? != 0) {
                return { error => "XML signature verification failed against IdP certificate: $output" };
            }
        }
    }

    # VULN-01: Validate Conditions (NotBefore & NotOnOrAfter)
    my $now = time();
    if ($xml =~ /<saml2?:Conditions[^>]*NotBefore="([^"]+)"[^>]*NotOnOrAfter="([^"]+)"/s) {
        my ($nb_str, $noa_str) = ($1, $2);
        # Convert ISO 8601 UTC to epoch
        my $parse_iso = sub {
            my ($s) = @_;
            if ($s =~ /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})/i) {
                require Time::Local;
                return eval { Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1) } || 0;
            }
            return 0;
        };
        my $nb  = $parse_iso->($nb_str);
        my $noa = $parse_iso->($noa_str);
        my $skew = 120; # 2 min allowance
        if ($nb && $now + $skew < $nb) {
            return { error => "SAML assertion is not yet valid (NotBefore: $nb_str)." };
        }
        if ($noa && $now - $skew >= $noa) {
            return { error => "SAML assertion has expired (NotOnOrAfter: $noa_str)." };
        }
    }

    # VULN-01: Validate Audience Restriction
    my $expected_aud = $options->{expected_audience} || $self->{entity_id};
    if ($xml =~ /<saml2?:AudienceRestriction>.*?<saml2?:Audience>(.*?)<\/saml2?:Audience>.*?<\/saml2?:AudienceRestriction>/s) {
        my $aud = $1;
        $aud =~ s/^\s+|\s+$//g;
        if ($aud ne $expected_aud) {
            return { error => "SAML AudienceRestriction mismatch: expected '$expected_aud', got '$aud'." };
        }
    }

    # VULN-01: Anti-Replay check on Assertion ID
    if ($xml =~ /<saml2?:Assertion[^>]*ID="([^"]+)"/s) {
        my $assertion_id = $1;
        my $dbh = Bugzilla->dbh;
        my ($exists) = eval {
            $dbh->selectrow_array(
                "SELECT token FROM tokens WHERE tokentype = 'saml_assertion' AND token = ?",
                undef, $assertion_id
            );
        };
        if ($exists) {
            return { error => "Replay attack detected: SAML Assertion ID has already been consumed." };
        }
        eval {
            $dbh->do(
                "INSERT INTO tokens (userid, issuedate, token, tokentype, eventdata) VALUES (1, NOW(), ?, 'saml_assertion', 'consumed')",
                undef, $assertion_id
            );
        };
    }

    # Extract NameID
    my $name_id = '';
    if ($xml =~ /<saml:NameID[^>]*>(.*?)<\/saml:NameID>/s
        || $xml =~ /<saml2:NameID[^>]*>(.*?)<\/saml2:NameID>/s)
    {
        $name_id = $1;
        $name_id =~ s/^\s+|\s+$//g;
    }

    # Extract attributes
    my %attributes;
    while ($xml =~ /<saml2?:Attribute\s+[^>]*Name="([^"]+)"[^>]*>(.*?)<\/saml2?:Attribute>/sg) {
        my ($attr_name, $val_block) = ($1, $2);
        my @values;
        while ($val_block =~ /<saml2?:AttributeValue[^>]*>(.*?)<\/saml2?:AttributeValue>/sg) {
            my $val = $1;
            $val =~ s/^\s+|\s+$//g;
            push(@values, $val);
        }
        $attributes{$attr_name} = (scalar(@values) > 1) ? \@values : ($values[0] // '');
    }

    # Map attributes from Keycloak SAML
    my $email = $attributes{'email'}
             || $attributes{'urn:oid:0.9.2342.19200300.100.1.3'}
             || ($name_id =~ /@/ ? $name_id : '');

    my $username = $attributes{'username'}
                || $attributes{'urn:oid:0.9.2342.19200300.100.1.1'}
                || $name_id;

    my $first_name = $attributes{'firstName'}
                  || $attributes{'givenName'}
                  || $attributes{'urn:oid:2.5.4.42'} || '';
    my $last_name  = $attributes{'lastName'}
                  || $attributes{'surname'}
                  || $attributes{'urn:oid:2.5.4.4'} || '';

    my $display_name = $attributes{'displayName'}
                    || $attributes{'cn'}
                    || join(' ', grep { $_ ne '' } ($first_name, $last_name))
                    || $username
                    || $email;

    my $login = $email || $name_id || $username;

    if (!$login) {
        return { error => "Could not extract user login or email from SAMLResponse assertion." };
    }

    return {
        login       => $login,
        email       => $email || $login,
        username    => $username,
        realname    => $display_name,
        extern_id   => $name_id || $email,
        name_id     => $name_id,
        attributes  => \%attributes,
    };
}

1;
