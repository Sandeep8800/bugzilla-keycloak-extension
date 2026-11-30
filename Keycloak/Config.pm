# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at http://mozilla.org/MPL/2.0/.

package Bugzilla::Extension::Keycloak;

use 5.14.0;
use strict;
use warnings;

use constant NAME => 'Keycloak';

use constant REQUIRED_MODULES => [
    { package => 'HTTP-Tiny',    module => 'HTTP::Tiny',    version => '0.014' },
    { package => 'JSON-PP',       module => 'JSON::PP',      version => '2.27' },
    { package => 'MIME-Base64',   module => 'MIME::Base64',  version => '3.08' },
    { package => 'Digest-SHA',    module => 'Digest::SHA',   version => '5.47' },
];

use constant OPTIONAL_MODULES => [
    {
        package => 'Compress-Zlib',
        module  => 'Compress::Zlib',
        version => '2.0',
        feature => ['keycloak_saml_compression'],
    },
];

__PACKAGE__->NAME;
