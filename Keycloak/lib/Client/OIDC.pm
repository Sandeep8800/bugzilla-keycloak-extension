# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak::Client::OIDC;

use 5.14.0;
use strict;
use warnings;

use Bugzilla;
use Bugzilla::Util qw(url_quote correct_urlbase);
use Bugzilla::Extension::Keycloak::Util qw(get_keycloak_param get_callback_url);
use HTTP::Tiny;
use JSON::PP;
use MIME::Base64 qw(decode_base64);

sub new {
    my ($class) = @_;
    my $server_url = get_keycloak_param('keycloak_server_url', 'http://localhost:8080');
    $server_url =~ s{/+$}{};
    my $realm = get_keycloak_param('keycloak_realm', 'master');

    my $internal_url = get_keycloak_param('keycloak_internal_url', '');
    $internal_url =~ s{/+$}{} if $internal_url;
    my $backchannel_url = $internal_url || $server_url;

    my $self = {
        server_url      => $server_url,
        backchannel_url => $backchannel_url,
        realm           => $realm,
        client_id       => get_keycloak_param('keycloak_oidc_client_id', 'bugzilla'),
        client_secret   => get_keycloak_param('keycloak_oidc_client_secret', ''),
        scope           => get_keycloak_param('keycloak_oidc_scope', 'openid email profile'),
        user_attr       => get_keycloak_param('keycloak_oidc_user_attr', 'email'),
    };
    return bless $self, $class;
}

sub get_auth_endpoint {
    my ($self) = @_;
    return "$self->{server_url}/realms/$self->{realm}/protocol/openid-connect/auth";
}

sub get_token_endpoint {
    my ($self) = @_;
    return "$self->{backchannel_url}/realms/$self->{realm}/protocol/openid-connect/token";
}

sub get_userinfo_endpoint {
    my ($self) = @_;
    return "$self->{backchannel_url}/realms/$self->{realm}/protocol/openid-connect/userinfo";
}

sub get_logout_endpoint {
    my ($self) = @_;
    return "$self->{server_url}/realms/$self->{realm}/protocol/openid-connect/logout";
}

sub get_logout_url {
    my ($self, $post_logout_redirect) = @_;
    my $endpoint = $self->get_logout_endpoint();
    $post_logout_redirect ||= correct_urlbase() . 'index.cgi';

    my %params = (
        client_id                => $self->{client_id},
        post_logout_redirect_uri => $post_logout_redirect,
    );

    my $query = join('&', map { url_quote($_) . '=' . url_quote($params{$_}) } sort keys %params);
    return "$endpoint?$query";
}

sub get_authorization_url {
    my ($self, $state, $target, $code_challenge) = @_;
    my $endpoint = $self->get_auth_endpoint();
    my $callback = get_callback_url('oidc');

    my %params = (
        client_id     => $self->{client_id},
        redirect_uri  => $callback,
        response_type => 'code',
        scope         => $self->{scope},
        state         => $state,
    );

    if ($code_challenge) {
        $params{code_challenge} = $code_challenge;
        $params{code_challenge_method} = 'S256';
    }

    my $query = join('&', map { url_quote($_) . '=' . url_quote($params{$_}) } sort keys %params);
    return "$endpoint?$query";
}

sub exchange_code {
    my ($self, $code, $code_verifier) = @_;
    my $endpoint = $self->get_token_endpoint();
    my $callback = get_callback_url('oidc');

    my %form = (
        grant_type   => 'authorization_code',
        code         => $code,
        redirect_uri => $callback,
        client_id    => $self->{client_id},
    );

    if ($code_verifier) {
        $form{code_verifier} = $code_verifier;
    }

    if ($self->{client_secret} ne '') {
        $form{client_secret} = $self->{client_secret};
    }

    my $ca_file = $ENV{PERL_LWP_SSL_CA_FILE} || get_keycloak_param('keycloak_ssl_ca_file', '');
    my %ssl_opts = (verify_SSL => ($endpoint =~ /^https:/i) ? 1 : 0);
    $ssl_opts{SSL_ca_file} = $ca_file if $ca_file;
    my $http = HTTP::Tiny->new(timeout => 15, %ssl_opts);
    my $response = $http->post_form($endpoint, \%form);

    if (!$response->{success}) {
        return {
            error => "Failed to exchange authorization code with Keycloak: " .
                     $response->{status} . " " . $response->{reason} . " (" . ($response->{content} || '') . ")"
        };
    }

    my $json_data = eval { JSON::PP::decode_json($response->{content}) };
    if ($@ || ref($json_data) ne 'HASH') {
        return { error => "Invalid JSON received from Keycloak token endpoint: $@" };
    }

    return $json_data;
}

sub get_userinfo {
    my ($self, $access_token) = @_;
    my $endpoint = $self->get_userinfo_endpoint();

    my %headers = (
        'Authorization' => "Bearer $access_token",
        'Accept'        => 'application/json',
    );

    my $ca_file = $ENV{PERL_LWP_SSL_CA_FILE} || get_keycloak_param('keycloak_ssl_ca_file', '');
    my %ssl_opts = (verify_SSL => ($endpoint =~ /^https:/i) ? 1 : 0);
    $ssl_opts{SSL_ca_file} = $ca_file if $ca_file;
    my $http = HTTP::Tiny->new(timeout => 15, %ssl_opts);
    my $response = $http->get($endpoint, { headers => \%headers });

    if (!$response->{success}) {
        return {
            error => "Failed to fetch userinfo from Keycloak: " .
                     $response->{status} . " " . $response->{reason}
        };
    }

    my $userinfo = eval { JSON::PP::decode_json($response->{content}) };
    if ($@ || ref($userinfo) ne 'HASH') {
        return { error => "Invalid JSON received from Keycloak userinfo endpoint: $@" };
    }

    return $userinfo;
}

sub parse_jwt_claims {
    my ($self, $jwt) = @_;
    return undef unless defined $jwt && $jwt =~ /^([^.]+)\.([^.]+)\.[^.]+$/;
    my ($header_b64, $payload_b64) = ($1, $2);

    # Reject alg: "none" explicitly
    $header_b64 =~ tr/-_/+\//;
    my $h_pad = (4 - length($header_b64) % 4) % 4;
    $header_b64 .= '=' x $h_pad;
    my $header_json = eval { decode_base64($header_b64) };
    if ($header_json) {
        my $header = eval { JSON::PP::decode_json($header_json) };
        if ($header && exists $header->{alg} && lc($header->{alg}) eq 'none') {
            return undef;
        }
    }

    # Convert Base64URL to standard Base64
    $payload_b64 =~ tr/-_/+\//;
    my $padding = (4 - length($payload_b64) % 4) % 4;
    $payload_b64 .= '=' x $padding;

    my $json_text = eval { decode_base64($payload_b64) };
    return undef if $@;

    my $claims = eval { JSON::PP::decode_json($json_text) };
    return undef unless ref($claims) eq 'HASH';

    # Validate Issuer
    my $expected_iss = "$self->{server_url}/realms/$self->{realm}";
    if ($claims->{iss} && $claims->{iss} ne $expected_iss) {
        return undef;
    }

    # Validate Audience
    if ($claims->{aud}) {
        my @auds = ref($claims->{aud}) eq 'ARRAY' ? @{$claims->{aud}} : ($claims->{aud});
        if (!grep { $_ eq $self->{client_id} } @auds) {
            return undef;
        }
    }

    # Validate Expiration
    if ($claims->{exp} && $claims->{exp} < time()) {
        return undef;
    }

    return $claims;
}

sub extract_identity {
    my ($self, $token_data, $userinfo) = @_;
    $userinfo ||= {};

    # If userinfo endpoint call succeeded, prefer its fields; fallback to ID token claims
    my $claims = {};
    if ($token_data && $token_data->{id_token}) {
        $claims = $self->parse_jwt_claims($token_data->{id_token}) || {};
    }

    # VULN-02: Require verified email
    my $email_verified = defined $userinfo->{email_verified} ? $userinfo->{email_verified} : $claims->{email_verified};
    if (defined $email_verified && !$email_verified) {
        return {
            error => "Keycloak account email is not verified. Authentication rejected."
        };
    }

    my $sub = $userinfo->{sub} || $claims->{sub} || '';
    my $email = $userinfo->{email} || $claims->{email} || '';
    my $preferred_username = $userinfo->{preferred_username} || $claims->{preferred_username} || '';
    my $name = $userinfo->{name} || $claims->{name} || '';

    if (!$name) {
        my $given = $userinfo->{given_name} || $claims->{given_name} || '';
        my $family = $userinfo->{family_name} || $claims->{family_name} || '';
        $name = join(' ', grep { $_ ne '' } ($given, $family));
    }
    $name ||= $preferred_username || $email;

    # Primary Bugzilla login
    my $login = ($self->{user_attr} eq 'preferred_username' && $preferred_username)
              ? $preferred_username
              : $email;

    return {
        login       => $login,
        email       => $email,
        username    => $preferred_username,
        realname    => $name,
        extern_id   => $sub,
        sub         => $sub,
    };
}

1;
