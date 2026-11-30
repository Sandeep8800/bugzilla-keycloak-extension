# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak::Config;

use 5.14.0;
use strict;
use warnings;

use Bugzilla::Config::Common;

our $sortkey = 350;

sub get_param_list {
    my ($class) = @_;

    my @param_list = (
        {
            name    => 'keycloak_enabled',
            type    => 'b',
            default => 0,
        },
        {
            name    => 'keycloak_server_url',
            type    => 't',
            default => 'http://localhost:8080',
        },
        {
            name    => 'keycloak_internal_url',
            type    => 't',
            default => '',
        },
        {
            name    => 'keycloak_realm',
            type    => 't',
            default => 'master',
        },
        {
            name    => 'keycloak_protocol',
            type    => 's',
            choices => ['oidc', 'saml', 'both'],
            default => 'oidc',
            checker => \&check_multi,
        },
        {
            name    => 'keycloak_oidc_client_id',
            type    => 't',
            default => 'bugzilla',
        },
        {
            name    => 'keycloak_oidc_client_secret',
            type    => 'p',
            default => '',
        },
        {
            name    => 'keycloak_oidc_scope',
            type    => 't',
            default => 'openid email profile',
        },
        {
            name    => 'keycloak_ssl_ca_file',
            type    => 't',
            default => '',
        },
        {
            name    => 'keycloak_oidc_user_attr',
            type    => 's',
            choices => ['email', 'preferred_username'],
            default => 'email',
            checker => \&check_multi,
        },
        {
            name    => 'keycloak_saml_entity_id',
            type    => 't',
            default => 'bugzilla',
        },
        {
            name    => 'keycloak_saml_idp_sso_url',
            type    => 't',
            default => '',
        },
        {
            name    => 'keycloak_saml_cert',
            type    => 'l',
            default => '',
        },
        {
            name    => 'keycloak_auto_create_user',
            type    => 'b',
            default => 1,
        },
        {
            name    => 'keycloak_button_text',
            type    => 't',
            default => 'Log in with Keycloak',
        },
    );

    return @param_list;
}

1;
