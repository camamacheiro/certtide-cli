#Requires -Version 5.1
<#
.SYNOPSIS
    Creates or reconciles the CertTide Data (BYOA) app registration in your own Entra tenant.

.DESCRIPTION
    Customer-run onboarding script for CertTide "bring your own app" (BYOA) mode.

    It creates a single-tenant (AzureADMyOrg) app registration in YOUR tenant that holds
    exactly two read-only Microsoft Graph application permissions:

        Application.Read.All
        DeviceManagementServiceConfig.Read.All

    and adds CertTide's PUBLIC certificate as the app's only credential that CertTide uses.
    No client secret is created and no private key is ever read or handled.

    The script does NOT grant admin consent. It prints the tenant ID, client (app) ID and the
    admin consent URL so that a Privileged Role Administrator or Global Administrator can
    review and grant consent separately.

    Apps the script creates are stamped with the marker tag 'CertTideBYOA' (and a note).
    Running it again is safe: an existing app with the same display name is reconciled
    (audience, permissions, service principal, certificate) instead of duplicated, but only
    when it carries that marker. An app with the same name and no marker is never changed
    unless -Force is passed. Every change asks for confirmation (ConfirmImpact is High)
    unless -Confirm:$false is passed.

    Nothing is written to disk and nothing is sent to CertTide. The Microsoft Graph sign-in
    is interactive and delegated, with a process-scoped token cache that is discarded when
    the script disconnects.

.PARAMETER CertificatePath
    Path to CertTide's public certificate (.cer, .crt or .pem; DER or PEM encoded).
    Files that contain a private key, PFX/PKCS#12 files and anything other than a single
    X.509 certificate are rejected.

.PARAMETER DisplayName
    Display name of the app registration. Defaults to "CertTide Data (BYOA)".

.PARAMETER TenantId
    Optional tenant ID or verified domain to sign in to. Defaults to the signed-in user's
    home tenant.

.PARAMETER SkipConnect
    Use the existing Microsoft Graph connection (Connect-MgGraph already run in this
    session) instead of signing in. The connection must be delegated and hold the
    Application.ReadWrite.All scope.

.PARAMETER ExpectedThumbprint
    Optional SHA-1 thumbprint that CertTide publishes for its public certificate. If given,
    the script stops before signing in or changing anything unless the certificate file's
    thumbprint matches. Case, spaces and colons are ignored.

.PARAMETER Force
    Reconcile an existing app with this display name even though it does not carry the
    CertTideBYOA marker tag, replacing its API permissions and adding the marker. Use it
    only for an app you know was set up for CertTide. It does not skip confirmation.

.EXAMPLE
    ./New-CertTideApp.ps1 -CertificatePath ./certtide-public.cer -WhatIf

    Shows what would be created or changed, without changing anything.

.EXAMPLE
    ./New-CertTideApp.ps1 -CertificatePath ./certtide-public.cer -ExpectedThumbprint '<thumbprint CertTide publishes>'

    Checks the certificate thumbprint, then creates or reconciles the app and prints the
    admin consent URL.

.OUTPUTS
    PSCustomObject with TenantId, ClientId, ObjectId, ServicePrincipalId,
    CertificateThumbprint, CertificateExpiry and AdminConsentUrl.

.NOTES
    MIT licensed. See LICENSE in this directory.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
[OutputType([pscustomobject])]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $CertificatePath,

    [ValidateLength(1, 120)]
    [string] $DisplayName = 'CertTide Data (BYOA)',

    [ValidateNotNullOrEmpty()]
    [string] $TenantId,

    [switch] $SkipConnect,

    [ValidateNotNullOrEmpty()]
    [string] $ExpectedThumbprint,

    [switch] $Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $PSBoundParameters.ContainsKey('InformationAction')) {
    $InformationPreference = 'Continue'
}

# The closed, explicit list of delegated scopes this script requests. Nothing else, and
# no offline_access. Application.ReadWrite.All is needed to create the app registration,
# its service principal and its certificate credential. Admin consent is NOT granted here.
$RequiredDelegatedScopes = @('Application.ReadWrite.All')

# Microsoft Graph and the only two application permissions (app roles) the app may hold.
# These are fixed: no parameter can add, remove or change them.
$GraphResourceAppId = '00000003-0000-0000-c000-000000000000'
$CertTideAppRoles = [ordered]@{
    'Application.Read.All'                   = '9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30'
    'DeviceManagementServiceConfig.Read.All' = '06a5fe6d-c49d-46a7-b082-56b1b14103c7'
}

$SignInAudience = 'AzureADMyOrg'
# Marker stamped on apps this script creates. Only an app carrying it is reconciled
# without -Force, so an unrelated app that happens to share the name is never changed.
$CertTideMarkerTag = 'CertTideBYOA'
$CertTideNotes = "Created by the CertTide BYOA onboarding script (tag $CertTideMarkerTag). Read-only access for certificate and secret expiry monitoring."
$ExpiryWarningDays = 30
$GraphCmdlets = @(
    'Connect-MgGraph',
    'Disconnect-MgGraph',
    'Get-MgContext',
    'Get-MgApplication',
    'New-MgApplication',
    'Update-MgApplication',
    'Get-MgServicePrincipal',
    'New-MgServicePrincipal',
    'Get-MgServicePrincipalAppRoleAssignment'
)

function Read-CertTidePublicCertificate {
    <#
    .SYNOPSIS
        Loads a public X.509 certificate and refuses anything that carries a private key.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Certificate file not found: $Path"
    }
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath

    $extension = [System.IO.Path]::GetExtension($resolved).ToLowerInvariant()
    if (@('.pfx', '.p12', '.key') -contains $extension) {
        throw "Refusing '$extension' file: only CertTide's PUBLIC certificate (.cer, .crt or .pem) is accepted. Never supply a private key or PFX."
    }
    if (@('.cer', '.crt', '.pem') -notcontains $extension) {
        throw "Unsupported certificate file type '$extension'. Use CertTide's public certificate (.cer, .crt or .pem)."
    }

    $bytes = [System.IO.File]::ReadAllBytes($resolved)
    if ($bytes.Length -eq 0 -or $bytes.Length -gt 65536) {
        throw 'Certificate file is empty or too large to be a single public certificate.'
    }

    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    if ($text -cmatch 'PRIVATE KEY') {
        throw 'Refusing certificate file: it contains a PRIVATE KEY. Only the public certificate is accepted.'
    }

    if ($text -cmatch '-----BEGIN ') {
        $blocks = [regex]::Matches($text, '-----BEGIN ([A-Z0-9 ]+)-----')
        if ($blocks.Count -ne 1 -or $blocks[0].Groups[1].Value -cne 'CERTIFICATE') {
            throw 'PEM file must contain exactly one CERTIFICATE block and nothing else.'
        }
        $match = [regex]::Match($text, '-----BEGIN CERTIFICATE-----(?<body>[A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----')
        if (-not $match.Success) {
            throw 'PEM CERTIFICATE block is malformed.'
        }
        $der = [System.Convert]::FromBase64String(($match.Groups['body'].Value -replace '\s', ''))
    }
    else {
        $der = $bytes
    }

    $contentType = [System.Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($der)
    if ($contentType -ne [System.Security.Cryptography.X509Certificates.X509ContentType]::Cert) {
        throw "Refusing certificate file: content type is '$contentType', expected a single public X.509 certificate (PFX/PKCS#12 is never accepted)."
    }

    $certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
    if ($certificate.HasPrivateKey) {
        throw 'Refusing certificate: it carries a private key. Only the public certificate is accepted.'
    }
    return $certificate
}

function ConvertTo-KeyIdentifierHex {
    <#
    .SYNOPSIS
        Normalises a key credential customKeyIdentifier (bytes, base64 or hex) to upper-case hex.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($null -eq $Value) {
        return ''
    }
    if ($Value -is [byte[]]) {
        return ([System.BitConverter]::ToString($Value) -replace '-', '')
    }
    $text = [string] $Value
    if ($text -match '^[0-9A-Fa-f]{40}$') {
        return $text.ToUpperInvariant()
    }
    try {
        return ([System.BitConverter]::ToString([System.Convert]::FromBase64String($text)) -replace '-', '')
    }
    catch {
        return $text.ToUpperInvariant()
    }
}

function Test-CertificateCredentialPresent {
    <#
    .SYNOPSIS
        True when a key credential for the given certificate thumbprint already exists.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object[]] $ExistingKey,

        [Parameter(Mandatory = $true)]
        [string] $Thumbprint
    )

    foreach ($credential in @($ExistingKey | Where-Object { $null -ne $_ })) {
        if ((ConvertTo-KeyIdentifierHex -Value $credential.CustomKeyIdentifier) -eq $Thumbprint) {
            return $true
        }
        if ($credential.Key -is [byte[]] -and $credential.Key.Length -gt 0) {
            $sha1 = [System.Security.Cryptography.SHA1]::Create()
            try {
                $keyHash = [System.BitConverter]::ToString($sha1.ComputeHash([byte[]] $credential.Key)) -replace '-', ''
            }
            finally {
                $sha1.Dispose()
            }
            if ($keyHash -eq $Thumbprint) {
                return $true
            }
        }
    }
    return $false
}

function Test-CertTideResourceAccess {
    <#
    .SYNOPSIS
        True when requiredResourceAccess is exactly the two CertTide Graph app roles.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object[]] $RequiredResourceAccess,

        [Parameter(Mandatory = $true)]
        [string] $ResourceAppId,

        [Parameter(Mandatory = $true)]
        [string[]] $AppRoleIds
    )

    $entries = @($RequiredResourceAccess | Where-Object { $null -ne $_ })
    if ($entries.Count -ne 1 -or $entries[0].ResourceAppId -ne $ResourceAppId) {
        return $false
    }
    $access = @($entries[0].ResourceAccess | Where-Object { $null -ne $_ })
    if ($access.Count -ne $AppRoleIds.Count) {
        return $false
    }
    foreach ($item in $access) {
        if ($item.Type -ne 'Role') {
            return $false
        }
    }
    $actual = @($access | ForEach-Object { ([string] $_.Id).ToLowerInvariant() } | Sort-Object -Unique)
    $expected = @($AppRoleIds | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
    return (@(Compare-Object -ReferenceObject $expected -DifferenceObject $actual).Count -eq 0)
}

function Test-CertTideMarker {
    <#
    .SYNOPSIS
        True when an app registration carries the CertTide BYOA marker tag.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]
        [object] $Application,

        [Parameter(Mandatory = $true)]
        [string] $Tag
    )

    if ($null -eq $Application -or $null -eq $Application.PSObject.Properties['Tags']) {
        return $false
    }
    foreach ($item in @($Application.Tags | Where-Object { $null -ne $_ })) {
        if ([string] $item -ceq $Tag) {
            return $true
        }
    }
    return $false
}

function ConvertTo-NormalizedThumbprint {
    <#
    .SYNOPSIS
        Upper-cases a SHA-1 thumbprint and strips spaces and colons; fails if it is not 40 hex digits.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Value
    )

    $normalized = ($Value -replace '[\s:]', '').ToUpperInvariant()
    if ($normalized -notmatch '^[0-9A-F]{40}$') {
        throw "-ExpectedThumbprint '$Value' is not a SHA-1 thumbprint (40 hexadecimal characters)."
    }
    return $normalized
}

function Assert-CertTideGraphContext {
    <#
    .SYNOPSIS
        Fails unless the Graph connection is delegated and holds every required scope.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Context,

        [Parameter(Mandatory = $true)]
        [string[]] $Scopes
    )

    if ($null -eq $Context -or [string]::IsNullOrEmpty([string] $Context.TenantId)) {
        throw 'Not connected to Microsoft Graph. Run without -SkipConnect, or run Connect-MgGraph first.'
    }
    if ([string] $Context.AuthType -ne 'Delegated') {
        throw "Microsoft Graph connection must be delegated (interactive admin sign-in), not '$($Context.AuthType)'."
    }
    $granted = @($Context.Scopes)
    foreach ($scope in $Scopes) {
        if ($granted -notcontains $scope) {
            throw "Microsoft Graph connection is missing the delegated scope '$scope'."
        }
    }
}

$missingCmdlets = @($GraphCmdlets | Where-Object { -not (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
if ($missingCmdlets.Count -gt 0) {
    throw ("Microsoft Graph PowerShell SDK not found (missing: {0}). Install it with: Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Applications -Scope CurrentUser" -f ($missingCmdlets -join ', '))
}

$certificate = Read-CertTidePublicCertificate -Path $CertificatePath
$thumbprint = $certificate.Thumbprint.ToUpperInvariant()
$certificateExpiry = $certificate.NotAfter.ToUniversalTime()

if ($PSBoundParameters.ContainsKey('ExpectedThumbprint')) {
    $expected = ConvertTo-NormalizedThumbprint -Value $ExpectedThumbprint
    if ($expected -cne $thumbprint) {
        throw "Certificate thumbprint mismatch: the file has $thumbprint but -ExpectedThumbprint is $expected. Do not continue: download CertTide's public certificate again from CertTide and compare it with the thumbprint CertTide publishes."
    }
    Write-Verbose "Certificate thumbprint $thumbprint matches -ExpectedThumbprint."
}
$nowUtc = [DateTime]::UtcNow

if ($certificateExpiry -le $nowUtc) {
    throw "Refusing certificate $thumbprint`: it expired on $($certificateExpiry.ToString('u')). Download CertTide's current public certificate."
}
if ($certificateExpiry -le $nowUtc.AddDays($ExpiryWarningDays)) {
    Write-Warning "Certificate $thumbprint expires on $($certificateExpiry.ToString('u')), within $ExpiryWarningDays days. Check that CertTide has published its next certificate."
}
if ($certificate.NotBefore.ToUniversalTime() -gt $nowUtc) {
    Write-Warning "Certificate $thumbprint is not valid until $($certificate.NotBefore.ToUniversalTime().ToString('u'))."
}

$desiredResourceAccess = @(
    @{
        ResourceAppId  = $GraphResourceAppId
        ResourceAccess = @(
            foreach ($roleId in $CertTideAppRoles.Values) {
                @{ Id = $roleId; Type = 'Role' }
            }
        )
    }
)
$newKeyCredential = @{
    Type                = 'AsymmetricX509Cert'
    Usage               = 'Verify'
    Key                 = $certificate.RawData
    CustomKeyIdentifier = $certificate.GetCertHash()
    DisplayName         = 'CertTide public certificate'
}
$permissionNames = $CertTideAppRoles.Keys -join ' and '

$connectedHere = $false
try {
    if (-not $SkipConnect) {
        $connectParams = @{
            Scopes       = $RequiredDelegatedScopes
            ContextScope = 'Process'
            NoWelcome    = $true
        }
        if ($PSBoundParameters.ContainsKey('TenantId')) {
            $connectParams['TenantId'] = $TenantId
        }
        Connect-MgGraph @connectParams | Out-Null
        $connectedHere = $true
    }

    $context = Get-MgContext
    Assert-CertTideGraphContext -Context $context -Scopes $RequiredDelegatedScopes
    $connectedTenantId = [string] $context.TenantId

    $escapedName = $DisplayName -replace "'", "''"
    $existingApps = @(Get-MgApplication -Filter "displayName eq '$escapedName'" -All)
    if ($existingApps.Count -gt 1) {
        throw ("{0} app registrations are named '{1}' (object IDs: {2}). Delete or rename the extras, or pass -DisplayName, then run again." -f $existingApps.Count, $DisplayName, (($existingApps | ForEach-Object { $_.Id }) -join ', '))
    }

    $application = $null
    if ($existingApps.Count -eq 0) {
        $target = "tenant $connectedTenantId"
        $action = "Create single-tenant app '$DisplayName' with $permissionNames (read-only) and public certificate $thumbprint"
        if ($PSCmdlet.ShouldProcess($target, $action)) {
            $application = New-MgApplication -DisplayName $DisplayName -SignInAudience $SignInAudience -RequiredResourceAccess $desiredResourceAccess -KeyCredentials @($newKeyCredential) -Tags @($CertTideMarkerTag) -Notes $CertTideNotes
            Write-Verbose "Created app registration $($application.Id)."
        }
    }
    else {
        $application = $existingApps[0]
        Write-Verbose "Found existing app registration $($application.Id) named '$DisplayName'."

        $changes = @{}
        if (-not (Test-CertTideMarker -Application $application -Tag $CertTideMarkerTag)) {
            if (-not $Force) {
                throw "An app registration named '$DisplayName' already exists (object ID $($application.Id)) but was not created by this script: it has no '$CertTideMarkerTag' tag. Nothing was changed. Pass -DisplayName to create a separate app, or pass -Force only if you are sure this app is meant for CertTide (its API permissions will be replaced)."
            }
            Write-Warning "App '$DisplayName' ($($application.Id)) has no '$CertTideMarkerTag' tag. -Force was passed, so it will be reconciled and tagged."
            $existingTags = @()
            if ($null -ne $application.PSObject.Properties['Tags']) {
                $existingTags = @($application.Tags | Where-Object { $null -ne $_ })
            }
            $changes['Tags'] = @($existingTags + $CertTideMarkerTag)
        }
        if ([string] $application.SignInAudience -ne $SignInAudience) {
            Write-Warning "App '$DisplayName' has signInAudience '$($application.SignInAudience)'. It will be set to '$SignInAudience' (single-tenant)."
            $changes['SignInAudience'] = $SignInAudience
        }
        $resourceAccessOk = Test-CertTideResourceAccess -RequiredResourceAccess @($application.RequiredResourceAccess) -ResourceAppId $GraphResourceAppId -AppRoleIds @($CertTideAppRoles.Values)
        if (-not $resourceAccessOk) {
            Write-Warning "App '$DisplayName' has API permissions other than exactly $permissionNames. They will be replaced with exactly those two."
            $changes['RequiredResourceAccess'] = $desiredResourceAccess
        }
        if ($changes.Count -gt 0) {
            if ($PSCmdlet.ShouldProcess("app $($application.Id)", "Reconcile $(($changes.Keys | Sort-Object) -join ' and ') to the CertTide BYOA configuration")) {
                Update-MgApplication -ApplicationId $application.Id @changes
            }
        }

        if (@($application.PasswordCredentials | Where-Object { $null -ne $_ }).Count -gt 0) {
            Write-Warning "App '$DisplayName' has client secrets. CertTide never uses a client secret; consider removing them in the Entra admin center (Certificates & secrets)."
        }

        # key is only returned when keyCredentials is explicitly selected on a single app.
        $withKeys = Get-MgApplication -ApplicationId $application.Id -Property 'id,keyCredentials'
        $existingKeys = @($withKeys.KeyCredentials | Where-Object { $null -ne $_ })
        if (Test-CertificateCredentialPresent -ExistingKey $existingKeys -Thumbprint $thumbprint) {
            Write-Verbose "Certificate $thumbprint is already on app $($application.Id)."
        }
        else {
            $keepKeys = @(
                foreach ($key in $existingKeys) {
                    if (-not ($key.Key -is [byte[]] -and $key.Key.Length -gt 0)) {
                        throw "Cannot read existing certificate $($key.KeyId) on app $($application.Id), so adding a certificate could remove it. Add $thumbprint in the Entra admin center instead (Certificates & secrets > Certificates > Upload)."
                    }
                    @{
                        KeyId               = $key.KeyId
                        Type                = $key.Type
                        Usage               = $key.Usage
                        Key                 = $key.Key
                        CustomKeyIdentifier = $key.CustomKeyIdentifier
                        DisplayName         = $key.DisplayName
                    }
                }
            )
            if ($PSCmdlet.ShouldProcess("app $($application.Id)", "Add public certificate $thumbprint (keeping $($keepKeys.Count) existing)")) {
                Update-MgApplication -ApplicationId $application.Id -KeyCredentials @($keepKeys + $newKeyCredential)
            }
        }
    }

    $servicePrincipalId = $null
    if ($null -ne $application) {
        $servicePrincipals = @(Get-MgServicePrincipal -Filter "appId eq '$($application.AppId)'" -All)
        if ($servicePrincipals.Count -eq 0) {
            if ($PSCmdlet.ShouldProcess("app $($application.AppId)", 'Create service principal (enterprise application)')) {
                $servicePrincipalId = (New-MgServicePrincipal -AppId $application.AppId).Id
            }
        }
        else {
            $servicePrincipalId = $servicePrincipals[0].Id
            $allowedRoleIds = @($CertTideAppRoles.Values)
            $extraGrants = @(Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $servicePrincipalId -All | Where-Object { $allowedRoleIds -notcontains ([string] $_.AppRoleId).ToLowerInvariant() })
            if ($extraGrants.Count -gt 0) {
                Write-Warning ("Service principal $servicePrincipalId already has {0} granted permission(s) beyond $permissionNames. Remove them in the Entra admin center (Enterprise applications > '$DisplayName' > Permissions)." -f $extraGrants.Count)
            }
        }
    }

    $clientId = $null
    $objectId = $null
    $adminConsentUrl = $null
    if ($null -ne $application) {
        $clientId = [string] $application.AppId
        $objectId = [string] $application.Id
        $adminConsentUrl = "https://login.microsoftonline.com/$connectedTenantId/adminconsent?client_id=$clientId"

        Write-Information ''
        Write-Information 'CertTide BYOA app is ready. Admin consent has NOT been granted by this script.'
        Write-Information "  Tenant ID:          $connectedTenantId"
        Write-Information "  Client (app) ID:    $clientId"
        Write-Information "  Certificate:        $thumbprint (expires $($certificateExpiry.ToString('u')))"
        Write-Information ''
        Write-Information 'A Privileged Role Administrator or Global Administrator must now grant admin consent, either:'
        Write-Information "  1. Open: $adminConsentUrl"
        Write-Information "  2. Or in the Entra admin center: App registrations > '$DisplayName' > API permissions >"
        Write-Information '     check that only Application.Read.All and DeviceManagementServiceConfig.Read.All are listed >'
        Write-Information '     Grant admin consent.'
        Write-Information 'Then enter the Tenant ID and Client (app) ID in CertTide. This script sends nothing to CertTide.'
    }

    [pscustomobject]@{
        TenantId              = $connectedTenantId
        ClientId              = $clientId
        ObjectId              = $objectId
        ServicePrincipalId    = $servicePrincipalId
        CertificateThumbprint = $thumbprint
        CertificateExpiry     = $certificateExpiry
        AdminConsentUrl       = $adminConsentUrl
    }
}
finally {
    if ($connectedHere) {
        Disconnect-MgGraph | Out-Null
    }
}
