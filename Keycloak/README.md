# Bugzilla Keycloak IAM Extension (OIDC & SAML 2.0)

This extension provides enterprise Single Sign-On (SSO) authentication for Bugzilla 5.2 using **Keycloak IAM** via **OpenID Connect (OIDC)** and **SAML 2.0**.

---

## Features

- **OpenID Connect (OIDC / OAuth 2.0)**:
  - Standard Authorization Code flow with CSRF protection (`state` token).
  - Backchannel token exchange (`/protocol/openid-connect/token`).
  - User profile & claims retrieval (`/protocol/openid-connect/userinfo` and ID token claims).
  - Uses Perl core modules (`HTTP::Tiny`, `JSON::PP`, `MIME::Base64`, `Digest::SHA`) with zero external CPAN installation required.
- **SAML 2.0 WebSSO**:
  - SAML 2.0 `AuthnRequest` generation via HTTP-Redirect binding (with deflate compression if `Compress::Zlib` is present).
  - SAML 2.0 `SAMLResponse` assertion consumption via HTTP-POST binding.
  - Extracts NameID, StatusCode, and SAML attribute statements (`email`, `username`, `firstName`, `lastName`, `displayName`).
- **User Auto-Provisioning & Linking**:
  - Automatically provisions new Bugzilla user accounts upon first successful login.
  - Binds the user to their Keycloak unique identifier (`sub` or `NameID`) in Bugzilla's `profiles.extern_id` column.
  - Respects existing local accounts (maps by matching email/username).
- **Seamless Bugzilla UI & Session Integration**:
  - Native login buttons rendered on Bugzilla's login page and mini-login header bar via Template Toolkit hooks.
  - Generates official Bugzilla session cookies (`Bugzilla_login` and `Bugzilla_logincookie`).
  - Dedicated administrative parameters panel (`Administration -> Parameters -> Keycloak IAM Authentication`).

---

## Setup Guide: Keycloak IAM Configuration

### Option A: OpenID Connect (OIDC) - Recommended

1. Open your Keycloak Administration Console (e.g., `http://localhost:8080/admin`).
2. Select or create your Realm (e.g. `bugzilla` or `master`).
3. Navigate to **Clients** -> **Create Client**:
   - **Client type**: `OpenID Connect`
   - **Client ID**: `bugzilla`
   - Click **Next**.
4. In **Capability config**:
   - **Client authentication**: `On` (Confidential client) or `Off` (Public client).
   - **Authentication flow**: Check `Standard flow` (Authorization Code Flow).
   - Click **Next**.
5. In **Access settings**:
   - **Root URL**: `http://<your-bugzilla-domain-or-ip>:8080/`
   - **Home URL**: `http://<your-bugzilla-domain-or-ip>:8080/`
   - **Valid redirect URIs**:
     - `http://<your-bugzilla-domain-or-ip>:8080/keycloak_callback.cgi*`
   - **Valid post logout redirect URIs**:
     - `http://<your-bugzilla-domain-or-ip>:8080/*`
   - **Web origins**: `+` (or your Bugzilla URL)
   - Click **Save**.
6. (If Confidential Client) Go to the **Credentials** tab:
   - Copy the **Client secret** (you will enter this in Bugzilla parameters).
7. In the **Client Scopes** tab:
   - Ensure `email`, `profile`, and `roles` are in the **Default** or **Optional** scopes.

---

### Option B: SAML 2.0

1. In Keycloak Admin Console, go to **Clients** -> **Create Client**:
   - **Client type**: `SAML`
   - **Client ID**: `bugzilla` (or your Bugzilla entity ID, e.g. `http://<your-bugzilla-domain-or-ip>:8080/`)
   - Click **Save**.
2. In the Client Settings:
   - **Name ID format**: `email`
   - **Root URL**: `http://<your-bugzilla-domain-or-ip>:8080/`
   - **Master SAML Processing URL**: `http://<your-bugzilla-domain-or-ip>:8080/keycloak_callback.cgi?protocol=saml`
   - **Valid redirect URIs**:
     - `http://<your-bugzilla-domain-or-ip>:8080/keycloak_callback.cgi*`
   - **Sign documents**: `ON`
   - **Sign assertions**: `ON`
   - Click **Save**.
3. Under the **Client Scopes** -> `bugzilla-dedicated` -> **Mappers**:
   - Ensure user attribute mappers are present for:
     - `email` (SAML Attribute Name: `email`)
     - `username` (SAML Attribute Name: `username`)
     - `firstName` and `lastName` (or `displayName`)
4. Download the Realm SAML Signing Certificate:
   - Go to **Realm Settings** -> **Keys** tab -> find `RS256` provider -> click **Certificate**.
   - Copy the certificate text into Bugzilla's `keycloak_saml_cert` parameter.

---

## Bugzilla Configuration

1. Log into Bugzilla as an Administrator.
2. Go to **Administration** -> **Parameters** -> **Keycloak IAM Authentication**:
   - **keycloak_enabled**: `On`
   - **keycloak_server_url**: `http://<keycloak-host>:8080`
   - **keycloak_realm**: `bugzilla` (or `master`)
   - **keycloak_protocol**: `oidc`, `saml`, or `both`
   - **keycloak_oidc_client_id**: `bugzilla`
   - **keycloak_oidc_client_secret**: `<client-secret>` (from Keycloak Credentials tab)
   - **keycloak_auto_create_user**: `On`
   - Click **Save Changes**.
3. (Optional) In **Administration** -> **Parameters** -> **User Authentication**:
   - Set **user_info_class** to:
     - `CGI,Keycloak`: Allows users to log in with either local username/password OR Keycloak SSO (recommended).
     - `Keycloak`: Forces all users through Keycloak SSO exclusively.

---

## Alternative: Reverse Proxy / Apache Web Server Authentication

In enterprise setups where you prefer the web server to handle cryptographic tokens directly:
- **OIDC**: Install `libapache2-mod-auth-openidc` in Docker / Apache and configure `OIDCProviderMetadataURL`, `OIDCClientID`, and `OIDCClientSecret`.
- **SAML**: Install `libapache2-mod-auth-mellon` in Docker / Apache with Keycloak IdP metadata.
- In Bugzilla: Set `user_info_class` to `Env` and specify `auth_env_email` as `OIDC_CLAIM_email` or `MELLON_email`. Bugzilla will read the pre-authenticated headers seamlessly.
