# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak::Auth::Verify;

use 5.14.0;
use strict;
use warnings;

use base qw(Bugzilla::Auth::Verify);

use Bugzilla;
use Bugzilla::Constants;
use Bugzilla::Extension::Keycloak::Util qw(get_keycloak_param);

use constant user_can_create_account => 1;
use constant extern_id_used          => 1;

# Keycloak manages passwords, so Bugzilla should not offer password changes
sub can_change_password {
    return 0;
}

sub check_credentials {
    my ($self, $params) = @_;
    # Verification happened at Keycloak via OIDC code token exchange or SAML assertion signature
    return $params;
}

sub create_or_update_user {
    my ($self, $params) = @_;

    # Check if auto_create_user is enabled in Keycloak settings
    my $auto_create = get_keycloak_param('keycloak_auto_create_user', 0);
    my $dbh = Bugzilla->dbh;
    my $username = $params->{username};
    my $extern_id = $params->{extern_id};

    # Check if user already exists in profiles
    my ($existing_id, $existing_extern_id) = $dbh->selectrow_array(
        "SELECT userid, extern_id FROM profiles WHERE login_name = ? OR extern_id = ?",
        undef, $username, $extern_id
    );

    # Block JIT account creation if auto_create is disabled
    if (!$existing_id && !$auto_create) {
        return {
            failure => AUTH_NODATA,
            error   => 'account_disabled',
            details => { reason => "Account creation is disabled. Contact your administrator." }
        };
    }

    # Hard security rule: Prevent auto-binding extern_id to an existing account with admin/bz_sudoers
    if ($existing_id && !$existing_extern_id && $extern_id) {
        my $user_obj = Bugzilla::User->new($existing_id);
        if ($user_obj->in_group('admin') || $user_obj->in_group('bz_sudoers')) {
            return {
                failure => AUTH_ERROR,
                error   => 'auth_failure',
                details => { reason => "Administrative accounts cannot be auto-linked via SSO without explicit admin linking." }
            };
        }
    }

    # Ensure a dummy password placeholder for externally authenticated users
    $params->{password} ||= '*';

    # Let Bugzilla::Auth::Verify handle finding by extern_id / login,
    # updating realname, and creating user account if allowed
    return $self->SUPER::create_or_update_user($params);
}

1;
