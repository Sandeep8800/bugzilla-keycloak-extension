# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak::Auth::Login;

use 5.14.0;
use strict;
use warnings;

use base qw(Bugzilla::Auth::Login);

use Bugzilla;
use Bugzilla::Constants;
use Bugzilla::Util qw(correct_urlbase url_quote);
use Bugzilla::Extension::Keycloak::Util qw(get_keycloak_param);

use constant can_login               => 1;
use constant can_logout              => 1;
use constant requires_persistence    => 1;
use constant requires_verification   => 0;
use constant user_can_create_account => 1;
use constant is_automatic            => 0;
use constant extern_id_used          => 1;

sub get_login_info {
    my ($self) = @_;

    # If Keycloak is not enabled, skip
    return { failure => AUTH_NODATA } unless get_keycloak_param('keycloak_enabled');

    # If an authenticated identity was stored in request_cache during callback processing
    my $identity = Bugzilla->request_cache->{keycloak_identity};
    if ($identity && $identity->{login}) {
        return {
            username  => $identity->{login},
            bz_username => $identity->{login},
            realname  => $identity->{realname},
            extern_id => $identity->{extern_id},
        };
    }

    return { failure => AUTH_NODATA };
}

sub fail_nodata {
    my ($self) = @_;

    # If Keycloak is enabled and is the only configured user_info_class,
    # redirect directly to Keycloak login
    my $info_class = Bugzilla->params->{'user_info_class'};
    if (get_keycloak_param('keycloak_enabled') && $info_class eq 'Keycloak') {
        my $cgi = Bugzilla->cgi;
        my $target = $cgi->url('-relative' => 1, '-query' => 1) || 'index.cgi';
        my $url = correct_urlbase() . "keycloak_login.cgi?target=" . url_quote($target);
        print $cgi->redirect($url);
        exit;
    }

    # Otherwise let Bugzilla display its normal login screen
    # which includes the "Log in with Keycloak" button via template hook
}

1;
