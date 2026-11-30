# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak;

use 5.14.0;
use strict;
use warnings;

use base qw(Bugzilla::Extension);

our $VERSION = '1.0.0';


sub config_add_panels {
    my ($self, $args) = @_;
    my $modules = $args->{panel_modules};
    $modules->{Keycloak} = "Bugzilla::Extension::Keycloak::Config";
}

sub config_modify_panels {
    my ($self, $args) = @_;
    my $panels = $args->{panels};

    if (exists $panels->{auth}) {
        my $auth_params = $panels->{auth}->{params};
        my ($info_class)   = grep { $_->{name} eq 'user_info_class' } @$auth_params;
        my ($verify_class) = grep { $_->{name} eq 'user_verify_class' } @$auth_params;

        if ($info_class && !grep { $_ eq 'Keycloak' } @{$info_class->{choices}}) {
            push(@{$info_class->{choices}}, 'CGI,Keycloak');
            push(@{$info_class->{choices}}, 'Keycloak,CGI');
            push(@{$info_class->{choices}}, 'Keycloak');
        }

        if ($verify_class && !grep { $_ eq 'Keycloak' } @{$verify_class->{choices}}) {
            push(@{$verify_class->{choices}}, 'Keycloak');
        }
    }
}

sub auth_login_methods {
    my ($self, $args) = @_;
    my $modules = $args->{modules};
    if (exists $modules->{Keycloak}) {
        $modules->{Keycloak} = 'Bugzilla/Extension/Keycloak/Auth/Login.pm';
    }
}

sub auth_verify_methods {
    my ($self, $args) = @_;
    my $modules = $args->{modules};
    if (exists $modules->{Keycloak}) {
        $modules->{Keycloak} = 'Bugzilla/Extension/Keycloak/Auth/Verify.pm';
    }
}

__PACKAGE__->NAME;
