# CertTide BYOA onboarding script

`New-CertTideApp.ps1` sets up CertTide's "bring your own app" (BYOA) mode. You run it
yourself, on your own machine, as an admin of your own Microsoft Entra tenant. It creates an
app registration that **you** own, which CertTide then uses to read certificate and secret
expiry data.

The script is MIT licensed (see [`LICENSE`](LICENSE)) so your IT team can read and audit
exactly what runs in your tenant. It is one self-contained file with no other dependencies
than the Microsoft Graph PowerShell SDK.

## What it does

1. Signs you in to Microsoft Graph, interactively and delegated, asking only for
   `Application.ReadWrite.All` (see [Delegated scope](#delegated-scope-and-roles)).
2. Creates a **single-tenant** app registration (`signInAudience` = `AzureADMyOrg`), by default
   named `CertTide Data (BYOA)`, holding exactly two read-only Microsoft Graph **application**
   permissions:

   | Permission | App role ID |
   |---|---|
   | `Application.Read.All` | `9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30` |
   | `DeviceManagementServiceConfig.Read.All` | `06a5fe6d-c49d-46a7-b082-56b1b14103c7` |

   These are hardcoded. No parameter can add, remove or change them.
   The app is tagged `CertTideBYOA` (see [Running it again](#running-it-again-idempotency)).
3. Adds CertTide's **public** certificate as the app's credential.
4. Creates the app's service principal (enterprise application).
5. Prints the tenant ID, client (app) ID and the admin consent URL, and returns them as an
   object:

   ```text
   TenantId              : 00000000-0000-0000-0000-000000000000
   ClientId              : 00000000-0000-0000-0000-000000000000
   ObjectId              : 00000000-0000-0000-0000-000000000000
   ServicePrincipalId    : 00000000-0000-0000-0000-000000000000
   CertificateThumbprint : 0000000000000000000000000000000000000000
   CertificateExpiry     : 01/01/2027 00:00:00
   AdminConsentUrl       : https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/adminconsent?client_id=00000000-0000-0000-0000-000000000000
   ```

## What it does NOT do

- **No client secret** is ever created. CertTide only authenticates with a certificate.
- **No private key** is read, handled or accepted. The script refuses any file containing
  `PRIVATE KEY`, any PFX/PKCS#12 file and anything that is not a single X.509 certificate.
- **No admin consent** is granted. Consent is a separate, deliberate step by a Privileged Role
  Administrator or Global Administrator (see [After running](#after-running)).
- **No write permissions** for CertTide. The app only ever holds the two read-only permissions
  above.
- **Nothing leaves your machine.** The script writes nothing to disk, uses a process-scoped
  Graph token cache (`Connect-MgGraph -ContextScope Process`) and disconnects when it finishes.
  It never prints or logs tokens.
- **No data is sent to CertTide.** You enter the tenant ID and client ID in CertTide yourself.

## Prerequisites

- PowerShell 7 (recommended) or Windows PowerShell 5.1.
- Microsoft Graph PowerShell SDK v2, the two modules used:

  ```powershell
  Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Applications -Scope CurrentUser
  ```

- CertTide's public certificate file (`.cer`, `.crt` or `.pem`, DER or PEM encoded),
  downloaded from CertTide, and the SHA-1 thumbprint CertTide publishes for it (see
  [Check the certificate thumbprint](#check-the-certificate-thumbprint)).
  The script refuses an expired certificate and warns if it expires within 30 days.

## Check the certificate thumbprint

The certificate you add decides who can sign in as the app once consent is granted. If the
file was swapped or tampered with, someone other than CertTide would get read access to your
tenant. So:

- Pass the thumbprint CertTide publishes as `-ExpectedThumbprint`. If it does not match the
  file's thumbprint, the script stops **before signing in or changing anything**. Case, spaces
  and colons are ignored, so you can paste it as shown.
- Whether or not you use `-ExpectedThumbprint`, **compare the thumbprint the script prints
  (`Certificate:` line and `CertificateThumbprint`) with the one CertTide publishes before you
  grant admin consent.** If they differ, do not grant consent; delete the certificate from the
  app (or the app) and contact CertTide through a channel you already trust.

## Delegated scope and roles

The script requests this closed list of delegated scopes, defined once as
`$RequiredDelegatedScopes` in the script, and nothing else (no `offline_access`):

| Scope | Why |
|---|---|
| `Application.ReadWrite.All` | Create or update the app registration, its certificate and its service principal |

It does not request any `AppRoleAssignment.*` scope, so it cannot grant consent.

| Step | Minimum Entra role |
|---|---|
| Run the script (create the app) | **Application Administrator** or **Cloud Application Administrator** |
| Grant admin consent | **Privileged Role Administrator** or **Global Administrator** |


## Usage

Preview first. `-WhatIf` signs in and reads, but changes nothing:

```powershell
./New-CertTideApp.ps1 -CertificatePath ./certtide-public.cer -ExpectedThumbprint '<thumbprint CertTide publishes>' -WhatIf
```

Then run it for real. Each change asks for confirmation first (the script's `ConfirmImpact` is
`High`); add `-Confirm:$false` to skip the prompts once you have reviewed the `-WhatIf` output:

```powershell
./New-CertTideApp.ps1 -CertificatePath ./certtide-public.cer -ExpectedThumbprint '<thumbprint CertTide publishes>'
```

Options:

| Parameter | Meaning |
|---|---|
| `-CertificatePath` | Required. CertTide's public certificate file |
| `-DisplayName` | App name. Default `CertTide Data (BYOA)` |
| `-TenantId` | Tenant ID or domain to sign in to. Default: your home tenant |
| `-SkipConnect` | Reuse the current `Connect-MgGraph` session. It must be delegated and include `Application.ReadWrite.All` |
| `-ExpectedThumbprint` | Optional, recommended. The thumbprint CertTide publishes; the script stops before any change if the file does not match |
| `-Force` | Reconcile a same-named app that has no `CertTideBYOA` tag (see below). Does not skip confirmation |

## After running

Admin consent is still needed. **First compare the printed certificate thumbprint with the
one CertTide publishes** (see [above](#check-the-certificate-thumbprint)). Only if they match,
a Privileged Role Administrator or Global Administrator either:

1. opens the printed URL,
   `https://login.microsoftonline.com/<tenantId>/adminconsent?client_id=<clientId>`, or
2. in the [Entra admin center](https://entra.microsoft.com): **Identity > Applications >
   App registrations > CertTide Data (BYOA) > API permissions**, checks that only
   `Application.Read.All` and `DeviceManagementServiceConfig.Read.All` are listed, then selects
   **Grant admin consent for &lt;your tenant&gt;**.

Then enter the tenant ID and client (app) ID in CertTide.

## Running it again (idempotency)

Running the script again is safe. Apps it creates carry a marker: the tag `CertTideBYOA`
(app registration `tags`) and a note saying the script created it. It looks up the app by
display name and:

- **fails** if more than one app has that name (rename or delete the extras first);
- creates the app if none exists;
- **fails without changing anything** if the app with that name has no `CertTideBYOA` tag, so
  an unrelated app that happens to share the name never has its permissions replaced. Use
  `-DisplayName` to create a separate app instead. Pass `-Force` only if you are sure that app
  is meant for CertTide (for example, one you set up by hand): it is then reconciled as below
  and the `CertTideBYOA` tag is added, keeping its other tags;
- otherwise reconciles the existing, tagged app (each change goes through `-WhatIf` /
  confirmation):
  - sets `signInAudience` back to `AzureADMyOrg` if it was changed;
  - sets the API permissions back to **exactly** the two above, removing anything else;
  - adds the certificate only if its thumbprint (`customKeyIdentifier`) is not already
    present, keeping any other certificates on the app;
  - creates the service principal if it is missing.

It also warns, without changing anything, if the app has client secrets or if permissions
beyond the two above were already granted (consented). Remove those in the Entra admin center.
Changing an app's API permissions does not revoke permissions that were already consented.

When CertTide rotates its certificate, run the script again with the new certificate. The old
one stays until you remove it (see below).

## Revoking CertTide's access

You own the app, so you can revoke at any time. Either:

- **Delete the app** (removes everything): Entra admin center > **App registrations** >
  CertTide Data (BYOA) > **Delete**. Or in PowerShell:

  ```powershell
  Connect-MgGraph -Scopes Application.ReadWrite.All -ContextScope Process
  Remove-MgApplication -ApplicationId <ObjectId>
  ```

- **Remove the certificate** (keeps the app, but CertTide can no longer sign in): Entra admin
  center > **App registrations** > CertTide Data (BYOA) > **Certificates & secrets** >
  **Certificates** > delete the CertTide certificate.

- **Remove consent only**: Entra admin center > **Enterprise applications** > CertTide Data
  (BYOA) > **Permissions** > revoke.

CertTide then marks the tenant as disconnected.

## Testing

Tests use [Pester](https://pester.dev) 5 or later. Every Microsoft Graph cmdlet, including
`Connect-MgGraph`, is mocked: the tests make no network calls and do not need the Graph SDK.

```powershell
Invoke-Pester -Path ./tests -Output Detailed
Invoke-ScriptAnalyzer -Path . -Recurse -Severity Error,Warning,Information
```

Both should report no failures and no findings.
