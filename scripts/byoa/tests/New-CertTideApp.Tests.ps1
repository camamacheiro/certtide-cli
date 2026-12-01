#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Pester 5 tests for New-CertTideApp.ps1. Every Microsoft Graph cmdlet is a local stub
# and is mocked, so no network call is made and the Graph SDK need not be installed.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Graph cmdlet stubs only declare parameters so Mock can filter on them.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Graph cmdlet stubs are always mocked.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'KeyCredentials stub parameter mirrors the Graph SDK; it carries public certificates only.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester shares BeforeAll/BeforeEach variables with It blocks and mocks.')]
param()

BeforeAll {
    $TestScriptPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'New-CertTideApp.ps1'

    $TestTenantId = '00000000-0000-0000-0000-000000000000'
    $TestAppObjectId = '11111111-1111-1111-1111-111111111111'
    $TestClientId = '22222222-2222-2222-2222-222222222222'
    $TestSpId = '33333333-3333-3333-3333-333333333333'
    $TestGraphAppId = '00000003-0000-0000-c000-000000000000'
    $TestRoleAppRead = '9a5d68dd-52b0-4cc2-bd40-abcf44ac3a30'
    $TestRoleDmscRead = '06a5fe6d-c49d-46a7-b082-56b1b14103c7'

    # Stubs so the Graph cmdlets exist and can be mocked. They must never run unmocked.
    function Connect-MgGraph { param([string[]] $Scopes, [string] $TenantId, [string] $ContextScope, [switch] $NoWelcome) throw 'unmocked' }
    function Disconnect-MgGraph { throw 'unmocked' }
    function Get-MgContext { throw 'unmocked' }
    function Get-MgApplication { param([string] $Filter, [switch] $All, [string] $ApplicationId, [string[]] $Property) throw 'unmocked' }
    function New-MgApplication { param([string] $DisplayName, [string] $SignInAudience, [object[]] $RequiredResourceAccess, [object[]] $KeyCredentials, [string[]] $Tags, [string] $Notes) throw 'unmocked' }
    function Update-MgApplication { param([string] $ApplicationId, [string] $SignInAudience, [object[]] $RequiredResourceAccess, [object[]] $KeyCredentials, [string[]] $Tags) throw 'unmocked' }
    function Get-MgServicePrincipal { param([string] $Filter, [switch] $All) throw 'unmocked' }
    function New-MgServicePrincipal { param([string] $AppId) throw 'unmocked' }
    function Get-MgServicePrincipalAppRoleAssignment { param([string] $ServicePrincipalId, [switch] $All) throw 'unmocked' }
    function Add-MgApplicationPassword { throw 'unmocked' }
    function New-MgServicePrincipalAppRoleAssignment { throw 'unmocked' }

    function New-TestCertificate {
        param([int] $NotBeforeDays = -1, [int] $NotAfterDays = 365)
        $ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=CertTide Test', $ecdsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $now = [DateTimeOffset]::UtcNow
        return $request.CreateSelfSigned($now.AddDays($NotBeforeDays), $now.AddDays($NotAfterDays))
    }

    function ConvertTo-Pem {
        param([byte[]] $Der)
        $body = [System.Convert]::ToBase64String($Der, [System.Base64FormattingOptions]::InsertLineBreaks)
        return "-----BEGIN CERTIFICATE-----`n$body`n-----END CERTIFICATE-----`n"
    }

    function New-TestCertificateFile {
        param([string] $Name, [int] $NotBeforeDays = -1, [int] $NotAfterDays = 365, [switch] $Pem)
        $cert = New-TestCertificate -NotBeforeDays $NotBeforeDays -NotAfterDays $NotAfterDays
        $der = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
        $path = Join-Path -Path $TestDrive -ChildPath $Name
        if ($Pem) {
            [System.IO.File]::WriteAllText($path, (ConvertTo-Pem -Der $der))
        }
        else {
            [System.IO.File]::WriteAllBytes($path, $der)
        }
        $public = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
        return [pscustomobject]@{ Path = $path; Thumbprint = $public.Thumbprint; RawData = $public.RawData; Hash = $public.GetCertHash() }
    }

    function New-AppObject {
        param(
            [string] $SignInAudience = 'AzureADMyOrg',
            [object[]] $RequiredResourceAccess,
            [object[]] $PasswordCredentials = @(),
            [string[]] $Tags = @('CertTideBYOA')
        )
        if (-not $PSBoundParameters.ContainsKey('RequiredResourceAccess')) {
            $RequiredResourceAccess = @(
                [pscustomobject]@{
                    ResourceAppId  = $TestGraphAppId
                    ResourceAccess = @(
                        [pscustomobject]@{ Id = $TestRoleAppRead; Type = 'Role' },
                        [pscustomobject]@{ Id = $TestRoleDmscRead; Type = 'Role' }
                    )
                }
            )
        }
        return [pscustomobject]@{
            Id                     = $TestAppObjectId
            AppId                  = $TestClientId
            DisplayName            = 'CertTide Data (BYOA)'
            SignInAudience         = $SignInAudience
            RequiredResourceAccess = $RequiredResourceAccess
            PasswordCredentials    = $PasswordCredentials
            KeyCredentials         = @()
            Tags                   = $Tags
        }
    }

    function New-KeyObject {
        param([byte[]] $Key, [object] $CustomKeyIdentifier, [string] $KeyId = '44444444-4444-4444-4444-444444444444')
        return [pscustomobject]@{
            KeyId               = $KeyId
            Type                = 'AsymmetricX509Cert'
            Usage               = 'Verify'
            Key                 = $Key
            CustomKeyIdentifier = $CustomKeyIdentifier
            DisplayName         = 'existing'
        }
    }

    $TestRun = @{
        CertificatePath   = $null
        SkipConnect       = $true
        InformationAction = 'Ignore'
        Confirm           = $false
    }
}

Describe 'New-CertTideApp.ps1' {
    BeforeEach {
        $TestCert = New-TestCertificateFile -Name 'certtide.cer'
        $TestRun.CertificatePath = $TestCert.Path

        Mock Connect-MgGraph { }
        Mock Disconnect-MgGraph { }
        Mock Get-MgContext {
            [pscustomobject]@{ TenantId = $TestTenantId; AuthType = 'Delegated'; Scopes = @('Application.ReadWrite.All') }
        }
        Mock Get-MgApplication { @() } -ParameterFilter { $Filter }
        Mock Get-MgApplication { [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @() } } -ParameterFilter { $ApplicationId }
        Mock New-MgApplication { [pscustomobject]@{ Id = $TestAppObjectId; AppId = $TestClientId } }
        Mock Update-MgApplication { }
        Mock Get-MgServicePrincipal { @() }
        Mock New-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }
        Mock Get-MgServicePrincipalAppRoleAssignment { @() }
        Mock Add-MgApplicationPassword { }
        Mock New-MgServicePrincipalAppRoleAssignment { }
    }

    Context 'new app' {
        It 'creates a single-tenant app with exactly the two read-only Graph app roles and the public cert' {
            $result = & $TestScriptPath @TestRun

            Should -Invoke New-MgApplication -Times 1 -Exactly -ParameterFilter {
                $access = @($RequiredResourceAccess)
                $roles = @($access[0].ResourceAccess)
                $DisplayName -eq 'CertTide Data (BYOA)' -and
                $SignInAudience -eq 'AzureADMyOrg' -and
                $access.Count -eq 1 -and
                $access[0].ResourceAppId -eq $TestGraphAppId -and
                $roles.Count -eq 2 -and
                @($roles | Where-Object { $_.Type -ne 'Role' }).Count -eq 0 -and
                (@($roles.Id | Sort-Object) -join ',') -eq (@($TestRoleDmscRead, $TestRoleAppRead) | Sort-Object) -join ','
            }
            Should -Invoke New-MgApplication -Times 1 -Exactly -ParameterFilter {
                $keys = @($KeyCredentials)
                $keys.Count -eq 1 -and
                $keys[0].Type -eq 'AsymmetricX509Cert' -and
                $keys[0].Usage -eq 'Verify' -and
                [System.Convert]::ToBase64String($keys[0].Key) -eq [System.Convert]::ToBase64String($TestCert.RawData) -and
                [System.Convert]::ToBase64String($keys[0].CustomKeyIdentifier) -eq [System.Convert]::ToBase64String($TestCert.Hash)
            }
            Should -Invoke New-MgServicePrincipal -Times 1 -Exactly -ParameterFilter { $AppId -eq $TestClientId }
            Should -Invoke Update-MgApplication -Times 0

            $result.TenantId | Should -Be $TestTenantId
            $result.ClientId | Should -Be $TestClientId
            $result.ObjectId | Should -Be $TestAppObjectId
            $result.ServicePrincipalId | Should -Be $TestSpId
            $result.CertificateThumbprint | Should -Be $TestCert.Thumbprint
            $result.CertificateExpiry | Should -BeOfType [datetime]
            $result.AdminConsentUrl | Should -Be "https://login.microsoftonline.com/$($TestTenantId)/adminconsent?client_id=$($TestClientId)"
        }

        It 'stamps the new app with the CertTideBYOA marker tag and a note' {
            & $TestScriptPath @TestRun | Out-Null
            Should -Invoke New-MgApplication -Times 1 -Exactly -ParameterFilter {
                @($Tags).Count -eq 1 -and $Tags[0] -ceq 'CertTideBYOA' -and $Notes -match 'CertTide BYOA onboarding script'
            }
        }

        It 'never creates a secret and never grants consent' {
            & $TestScriptPath @TestRun | Out-Null
            Should -Invoke Add-MgApplicationPassword -Times 0
            Should -Invoke New-MgServicePrincipalAppRoleAssignment -Times 0
        }

        It 'accepts a PEM-encoded public certificate' {
            $pem = New-TestCertificateFile -Name 'certtide.pem' -Pem
            $run = $TestRun.Clone()
            $run.CertificatePath = $pem.Path
            $result = & $TestScriptPath @run
            $result.CertificateThumbprint | Should -Be $pem.Thumbprint
        }

        It 'uses a custom display name and escapes it in the filter' {
            $run = $TestRun.Clone()
            $run.DisplayName = "Contoso's CertTide"
            & $TestScriptPath @run | Out-Null
            Should -Invoke Get-MgApplication -Times 1 -Exactly -ParameterFilter { $Filter -eq "displayName eq 'Contoso''s CertTide'" }
            Should -Invoke New-MgApplication -Times 1 -Exactly -ParameterFilter { $DisplayName -eq "Contoso's CertTide" }
        }
    }

    Context 'WhatIf' {
        It 'makes no changes' {
            $result = & $TestScriptPath @TestRun -WhatIf
            Should -Invoke New-MgApplication -Times 0
            Should -Invoke Update-MgApplication -Times 0
            Should -Invoke New-MgServicePrincipal -Times 0
            $result.ClientId | Should -BeNullOrEmpty
            $result.CertificateThumbprint | Should -Be $TestCert.Thumbprint
        }

        It 'makes no changes to an existing app that needs reconciling' {
            Mock Get-MgApplication { New-AppObject -SignInAudience 'AzureADMultipleOrgs' } -ParameterFilter { $Filter }
            & $TestScriptPath @TestRun -WhatIf -WarningAction SilentlyContinue | Out-Null
            Should -Invoke Update-MgApplication -Times 0
            Should -Invoke New-MgServicePrincipal -Times 0
        }
    }

    Context 'existing app marker' {
        BeforeEach {
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }
        }

        It 'refuses to touch a same-named app without the marker' {
            Mock Get-MgApplication {
                New-AppObject -Tags @() -RequiredResourceAccess @(
                    [pscustomobject]@{ ResourceAppId = '66666666-6666-6666-6666-666666666666'; ResourceAccess = @() }
                )
            } -ParameterFilter { $Filter }

            { & $TestScriptPath @TestRun } | Should -Throw '*has no ''CertTideBYOA'' tag*-Force*'
            Should -Invoke Update-MgApplication -Times 0
            Should -Invoke New-MgApplication -Times 0
            Should -Invoke New-MgServicePrincipal -Times 0
        }

        It 'refuses an app whose Tags property is missing entirely' {
            Mock Get-MgApplication {
                $app = New-AppObject
                $app.PSObject.Properties.Remove('Tags')
                $app
            } -ParameterFilter { $Filter }

            { & $TestScriptPath @TestRun } | Should -Throw '*CertTideBYOA*'
            Should -Invoke Update-MgApplication -Times 0
        }

        It 'treats the marker as case-sensitive' {
            Mock Get-MgApplication { New-AppObject -Tags @('certtidebyoa') } -ParameterFilter { $Filter }
            { & $TestScriptPath @TestRun } | Should -Throw '*CertTideBYOA*'
            Should -Invoke Update-MgApplication -Times 0
        }

        It 'refuses an unmarked app even with -WhatIf' {
            Mock Get-MgApplication { New-AppObject -Tags @('other') } -ParameterFilter { $Filter }
            { & $TestScriptPath @TestRun -WhatIf } | Should -Throw '*CertTideBYOA*'
        }

        It 'reconciles and tags an unmarked app with -Force, keeping its other tags' {
            Mock Get-MgApplication { New-AppObject -Tags @('other') } -ParameterFilter { $Filter }

            & $TestScriptPath @TestRun -Force -WarningVariable warnings -WarningAction SilentlyContinue | Out-Null

            Should -Invoke Update-MgApplication -Times 1 -Exactly -ParameterFilter {
                $ApplicationId -eq $TestAppObjectId -and (@($Tags) -join ',') -ceq 'other,CertTideBYOA'
            }
            ($warnings -join "`n") | Should -Match '-Force was passed'
        }

        It 'reconciles an unmarked app with -Force when it has no Tags property' {
            Mock Get-MgApplication {
                $app = New-AppObject
                $app.PSObject.Properties.Remove('Tags')
                $app
            } -ParameterFilter { $Filter }

            & $TestScriptPath @TestRun -Force -WarningAction SilentlyContinue | Out-Null
            Should -Invoke Update-MgApplication -Times 1 -Exactly -ParameterFilter { (@($Tags) -join ',') -ceq 'CertTideBYOA' }
        }

        It 'does not re-tag an app that already carries the marker' {
            Mock Get-MgApplication { New-AppObject -Tags @('other', 'CertTideBYOA') } -ParameterFilter { $Filter }
            & $TestScriptPath @TestRun -Force | Out-Null
            Should -Invoke Update-MgApplication -Times 0
        }

        It 'makes no changes to an unmarked app with -Force -WhatIf' {
            Mock Get-MgApplication { New-AppObject -Tags @() -SignInAudience 'AzureADMultipleOrgs' } -ParameterFilter { $Filter }
            & $TestScriptPath @TestRun -Force -WhatIf -WarningAction SilentlyContinue | Out-Null
            Should -Invoke Update-MgApplication -Times 0
        }

        It 'gates the reconcile on ShouldProcess (inherited WhatIfPreference changes nothing)' {
            Mock Get-MgApplication { New-AppObject -Tags @() -SignInAudience 'AzureADMultipleOrgs' } -ParameterFilter { $Filter }
            $run = $TestRun.Clone()
            $run.Remove('Confirm')
            # A test host cannot answer a confirmation prompt, so this proves the gate via the
            # preference variable; the static test checks ConfirmImpact is High.
            $WhatIfPreference = $true
            try {
                & $TestScriptPath @run -Force -WarningAction SilentlyContinue | Out-Null
            }
            finally {
                $WhatIfPreference = $false
            }
            Should -Invoke Update-MgApplication -Times 0
        }
    }

    Context 'expected thumbprint' {
        It 'continues when the thumbprint matches, ignoring case, spaces and colons' {
            $lower = $TestCert.Thumbprint.ToLowerInvariant()
            $spaced = (($lower -split '(.{2})' | Where-Object { $_ }) -join ' ')
            $run = $TestRun.Clone()
            $run.ExpectedThumbprint = "  $spaced  "
            $result = & $TestScriptPath @run
            $result.CertificateThumbprint | Should -Be $TestCert.Thumbprint
            Should -Invoke New-MgApplication -Times 1 -Exactly

            $run.ExpectedThumbprint = (($TestCert.Thumbprint -split '(.{2})' | Where-Object { $_ }) -join ':')
            & $TestScriptPath @run | Out-Null
            Should -Invoke New-MgApplication -Times 2 -Exactly
        }

        It 'stops before any Graph call when the thumbprint does not match' {
            $other = New-TestCertificateFile -Name 'other.cer'
            $run = $TestRun.Clone()
            $run.Remove('SkipConnect')
            $run.ExpectedThumbprint = $other.Thumbprint
            { & $TestScriptPath @run } | Should -Throw '*thumbprint mismatch*'
            Should -Invoke Connect-MgGraph -Times 0
            Should -Invoke Get-MgContext -Times 0
            Should -Invoke Get-MgApplication -Times 0
            Should -Invoke New-MgApplication -Times 0
            Should -Invoke Update-MgApplication -Times 0
            Should -Invoke New-MgServicePrincipal -Times 0
        }

        It 'stops before any Graph call when the expected thumbprint is malformed' {
            $run = $TestRun.Clone()
            $run.Remove('SkipConnect')
            $run.ExpectedThumbprint = 'not-a-thumbprint'
            { & $TestScriptPath @run } | Should -Throw '*40 hexadecimal*'
            Should -Invoke Connect-MgGraph -Times 0
            Should -Invoke Get-MgApplication -Times 0
        }

        It 'stops on a mismatch even with -WhatIf' {
            $run = $TestRun.Clone()
            $run.ExpectedThumbprint = '0' * 40
            { & $TestScriptPath @run -WhatIf } | Should -Throw '*thumbprint mismatch*'
            Should -Invoke Get-MgContext -Times 0
        }
    }

    Context 'existing app (idempotency)' {
        It 'changes nothing when the app is already correct' {
            Mock Get-MgApplication { New-AppObject } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }

            $result = & $TestScriptPath @TestRun

            Should -Invoke New-MgApplication -Times 0
            Should -Invoke Update-MgApplication -Times 0
            Should -Invoke New-MgServicePrincipal -Times 0
            Should -Invoke Get-MgApplication -Times 1 -Exactly -ParameterFilter { $ApplicationId -eq $TestAppObjectId -and $Property -contains 'id,keyCredentials' }
            $result.ServicePrincipalId | Should -Be $TestSpId
            $result.ClientId | Should -Be $TestClientId
        }

        It 'recognises the cert by a base64 customKeyIdentifier' {
            Mock Get-MgApplication { New-AppObject } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $null -CustomKeyIdentifier ([System.Convert]::ToBase64String($TestCert.Hash))) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }

            & $TestScriptPath @TestRun | Out-Null
            Should -Invoke Update-MgApplication -Times 0
        }

        It 'replaces extra permissions with exactly the two roles' {
            Mock Get-MgApplication {
                New-AppObject -RequiredResourceAccess @(
                    [pscustomobject]@{
                        ResourceAppId  = $TestGraphAppId
                        ResourceAccess = @(
                            [pscustomobject]@{ Id = $TestRoleAppRead; Type = 'Role' },
                            [pscustomobject]@{ Id = $TestRoleDmscRead; Type = 'Role' },
                            [pscustomobject]@{ Id = '55555555-5555-5555-5555-555555555555'; Type = 'Role' }
                        )
                    },
                    [pscustomobject]@{ ResourceAppId = '66666666-6666-6666-6666-666666666666'; ResourceAccess = @() }
                )
            } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }

            & $TestScriptPath @TestRun -WarningVariable warnings -WarningAction SilentlyContinue | Out-Null

            Should -Invoke Update-MgApplication -Times 1 -Exactly -ParameterFilter {
                $access = @($RequiredResourceAccess)
                $roles = @($access[0].ResourceAccess)
                $ApplicationId -eq $TestAppObjectId -and
                $access.Count -eq 1 -and
                $access[0].ResourceAppId -eq $TestGraphAppId -and
                $roles.Count -eq 2 -and
                (@($roles.Id | Sort-Object) -join ',') -eq (@($TestRoleDmscRead, $TestRoleAppRead) | Sort-Object) -join ','
            }
            ($warnings -join "`n") | Should -Match 'replaced with exactly those two'
        }

        It 'replaces delegated scopes that use the right IDs' {
            Mock Get-MgApplication {
                New-AppObject -RequiredResourceAccess @(
                    [pscustomobject]@{
                        ResourceAppId  = $TestGraphAppId
                        ResourceAccess = @(
                            [pscustomobject]@{ Id = $TestRoleAppRead; Type = 'Scope' },
                            [pscustomobject]@{ Id = $TestRoleDmscRead; Type = 'Role' }
                        )
                    }
                )
            } -ParameterFilter { $Filter }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }

            & $TestScriptPath @TestRun -WarningAction SilentlyContinue | Out-Null
            Should -Invoke Update-MgApplication -Times 1 -Exactly -ParameterFilter { $null -ne $RequiredResourceAccess }
        }

        It 'sets signInAudience back to AzureADMyOrg' {
            Mock Get-MgApplication { New-AppObject -SignInAudience 'AzureADMultipleOrgs' } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }

            & $TestScriptPath @TestRun -WarningAction SilentlyContinue | Out-Null
            Should -Invoke Update-MgApplication -Times 1 -Exactly -ParameterFilter { $SignInAudience -eq 'AzureADMyOrg' -and $null -eq $RequiredResourceAccess }
        }

        It 'adds the cert while keeping existing certificates' {
            $other = New-TestCertificateFile -Name 'other.cer'
            Mock Get-MgApplication { New-AppObject } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $other.RawData -CustomKeyIdentifier $other.Hash) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }

            & $TestScriptPath @TestRun | Out-Null

            Should -Invoke Update-MgApplication -Times 1 -Exactly -ParameterFilter {
                $keys = @($KeyCredentials)
                $keys.Count -eq 2 -and
                $keys[0].KeyId -eq '44444444-4444-4444-4444-444444444444' -and
                [System.Convert]::ToBase64String($keys[0].Key) -eq [System.Convert]::ToBase64String($other.RawData) -and
                [System.Convert]::ToBase64String($keys[1].Key) -eq [System.Convert]::ToBase64String($TestCert.RawData)
            }
        }

        It 'refuses to add the cert when an existing certificate cannot be read back' {
            Mock Get-MgApplication { New-AppObject } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $null -CustomKeyIdentifier 'AAAA') }
            } -ParameterFilter { $ApplicationId }

            { & $TestScriptPath @TestRun } | Should -Throw '*Cannot read existing certificate*'
            Should -Invoke Update-MgApplication -Times 0
        }

        It 'creates a missing service principal' {
            Mock Get-MgApplication { New-AppObject } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }

            $result = & $TestScriptPath @TestRun
            Should -Invoke New-MgServicePrincipal -Times 1 -Exactly -ParameterFilter { $AppId -eq $TestClientId }
            $result.ServicePrincipalId | Should -Be $TestSpId
        }

        It 'warns about granted permissions beyond the two roles' {
            Mock Get-MgApplication { New-AppObject } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }
            Mock Get-MgServicePrincipalAppRoleAssignment {
                [pscustomobject]@{ AppRoleId = $TestRoleAppRead },
                [pscustomobject]@{ AppRoleId = '55555555-5555-5555-5555-555555555555' }
            }

            & $TestScriptPath @TestRun -WarningVariable warnings -WarningAction SilentlyContinue | Out-Null
            ($warnings -join "`n") | Should -Match '1 granted permission'
        }

        It 'warns about client secrets on the app' {
            Mock Get-MgApplication { New-AppObject -PasswordCredentials @([pscustomobject]@{ KeyId = 'x' }) } -ParameterFilter { $Filter }
            Mock Get-MgApplication {
                [pscustomobject]@{ Id = $TestAppObjectId; KeyCredentials = @(New-KeyObject -Key $TestCert.RawData -CustomKeyIdentifier $TestCert.Hash) }
            } -ParameterFilter { $ApplicationId }
            Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $TestSpId } }

            & $TestScriptPath @TestRun -WarningVariable warnings -WarningAction SilentlyContinue | Out-Null
            ($warnings -join "`n") | Should -Match 'client secrets'
        }

        It 'fails when several apps share the display name' {
            Mock Get-MgApplication { New-AppObject; New-AppObject } -ParameterFilter { $Filter }
            { & $TestScriptPath @TestRun } | Should -Throw '*2 app registrations are named*'
            Should -Invoke New-MgApplication -Times 0
            Should -Invoke Update-MgApplication -Times 0
        }
    }

    Context 'certificate validation' {
        It 'refuses a PEM file containing a private key' {
            $path = Join-Path -Path $TestDrive -ChildPath 'withkey.pem'
            # Marker built by concatenation so secret scanners do not flag this test file.
            $marker = 'PRIVATE' + ' KEY'
            $pem = (ConvertTo-Pem -Der $TestCert.RawData) + "-----BEGIN $marker-----`nAAAA`n-----END $marker-----`n"
            [System.IO.File]::WriteAllText($path, $pem)
            $run = $TestRun.Clone()
            $run.CertificatePath = $path
            { & $TestScriptPath @run } | Should -Throw '*PRIVATE KEY*'
            Should -Invoke New-MgApplication -Times 0
        }

        It 'refuses a .pfx file' {
            $path = Join-Path -Path $TestDrive -ChildPath 'certtide.pfx'
            [System.IO.File]::WriteAllBytes($path, (New-TestCertificate).Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx))
            $run = $TestRun.Clone()
            $run.CertificatePath = $path
            { & $TestScriptPath @run } | Should -Throw '*Refusing*'
        }

        It 'refuses PFX content renamed to .cer' {
            $path = Join-Path -Path $TestDrive -ChildPath 'renamed.cer'
            [System.IO.File]::WriteAllBytes($path, (New-TestCertificate).Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx))
            $run = $TestRun.Clone()
            $run.CertificatePath = $path
            { & $TestScriptPath @run } | Should -Throw '*Refusing*'
            Should -Invoke New-MgApplication -Times 0
        }

        It 'refuses a PEM file with more than one block' {
            $path = Join-Path -Path $TestDrive -ChildPath 'two.pem'
            [System.IO.File]::WriteAllText($path, (ConvertTo-Pem -Der $TestCert.RawData) + (ConvertTo-Pem -Der $TestCert.RawData))
            $run = $TestRun.Clone()
            $run.CertificatePath = $path
            { & $TestScriptPath @run } | Should -Throw '*exactly one CERTIFICATE*'
        }

        It 'refuses an unsupported file type' {
            $path = Join-Path -Path $TestDrive -ChildPath 'cert.txt'
            [System.IO.File]::WriteAllBytes($path, $TestCert.RawData)
            $run = $TestRun.Clone()
            $run.CertificatePath = $path
            { & $TestScriptPath @run } | Should -Throw '*Unsupported*'
        }

        It 'refuses a missing file' {
            $run = $TestRun.Clone()
            $run.CertificatePath = Join-Path -Path $TestDrive -ChildPath 'missing.cer'
            { & $TestScriptPath @run } | Should -Throw '*not found*'
        }

        It 'refuses an expired certificate' {
            $expired = New-TestCertificateFile -Name 'expired.cer' -NotBeforeDays -30 -NotAfterDays -1
            $run = $TestRun.Clone()
            $run.CertificatePath = $expired.Path
            { & $TestScriptPath @run } | Should -Throw '*expired*'
            Should -Invoke New-MgApplication -Times 0
        }

        It 'warns when the certificate expires within 30 days' {
            $soon = New-TestCertificateFile -Name 'soon.cer' -NotAfterDays 10
            $run = $TestRun.Clone()
            $run.CertificatePath = $soon.Path
            & $TestScriptPath @run -WarningVariable warnings -WarningAction SilentlyContinue | Out-Null
            ($warnings -join "`n") | Should -Match 'within 30 days'
            Should -Invoke New-MgApplication -Times 1 -Exactly
        }
    }

    Context 'Graph connection' {
        It 'signs in with only Application.ReadWrite.All, a process-scoped cache, and disconnects' {
            $run = $TestRun.Clone()
            $run.Remove('SkipConnect')
            & $TestScriptPath @run | Out-Null
            Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter {
                @($Scopes).Count -eq 1 -and $Scopes[0] -eq 'Application.ReadWrite.All' -and $ContextScope -eq 'Process'
            }
            Should -Invoke Disconnect-MgGraph -Times 1 -Exactly
        }

        It 'passes -TenantId to Connect-MgGraph' {
            $run = $TestRun.Clone()
            $run.Remove('SkipConnect')
            $run.TenantId = $TestTenantId
            & $TestScriptPath @run | Out-Null
            Should -Invoke Connect-MgGraph -Times 1 -Exactly -ParameterFilter { $TenantId -eq $TestTenantId }
        }

        It 'disconnects even when it fails after signing in' {
            Mock Get-MgApplication { New-AppObject; New-AppObject } -ParameterFilter { $Filter }
            $run = $TestRun.Clone()
            $run.Remove('SkipConnect')
            { & $TestScriptPath @run } | Should -Throw
            Should -Invoke Disconnect-MgGraph -Times 1 -Exactly
        }

        It 'does not connect or disconnect with -SkipConnect' {
            & $TestScriptPath @TestRun | Out-Null
            Should -Invoke Connect-MgGraph -Times 0
            Should -Invoke Disconnect-MgGraph -Times 0
        }

        It 'fails when the existing connection lacks the scope' {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = $TestTenantId; AuthType = 'Delegated'; Scopes = @('User.Read') } }
            { & $TestScriptPath @TestRun } | Should -Throw '*Application.ReadWrite.All*'
            Should -Invoke Get-MgApplication -Times 0
        }

        It 'fails when the existing connection is app-only' {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = $TestTenantId; AuthType = 'AppOnly'; Scopes = @('Application.ReadWrite.All') } }
            { & $TestScriptPath @TestRun } | Should -Throw '*delegated*'
        }

        It 'fails when not connected' {
            Mock Get-MgContext { $null }
            { & $TestScriptPath @TestRun } | Should -Throw '*Not connected*'
        }
    }

    Context 'static guarantees' {
        BeforeAll {
            $TestSource = Get-Content -LiteralPath $TestScriptPath -Raw
        }

        It 'defines the delegated scope list as a single constant holding only Application.ReadWrite.All' {
            $found = [regex]::Matches($TestSource, '(?m)^\$RequiredDelegatedScopes\s*=\s*(.+)$')
            $found.Count | Should -Be 1
            $found[0].Groups[1].Value.Trim() | Should -Be "@('Application.ReadWrite.All')"
            # offline_access may only appear in comments that say it is not requested.
            $code = ($TestSource -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
            $code | Should -Not -Match 'offline_access'
        }

        It 'does not expose parameters that could change permissions or credentials' {
            $parameters = (Get-Command -Name $TestScriptPath).Parameters.Keys
            foreach ($name in @('CertificatePath', 'DisplayName', 'TenantId', 'SkipConnect', 'ExpectedThumbprint', 'Force')) {
                $parameters | Should -Contain $name
            }
            $parameters | Should -Not -Contain 'Permission'
            $parameters | Should -Not -Contain 'Scopes'
            $parameters | Should -Not -Contain 'AppRoleId'
        }

        It 'declares SupportsShouldProcess with ConfirmImpact High' {
            $TestSource | Should -Match "(?m)^\[CmdletBinding\(SupportsShouldProcess = \`$true, ConfirmImpact = 'High'\)\]"
        }

        It 'hardcodes only the two app role IDs' {
            $guids = [regex]::Matches($TestSource, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}') | ForEach-Object { $_.Value.ToLowerInvariant() } | Sort-Object -Unique
            @($guids) | Should -Be (@($TestGraphAppId, $TestRoleAppRead, $TestRoleDmscRead) | Sort-Object)
        }

        It 'never creates secrets, grants consent or writes files' {
            foreach ($pattern in @('Add-MgApplicationPassword', 'PasswordCredential\s*=', 'AppRoleAssignment\.ReadWrite', 'New-MgServicePrincipalAppRoleAssignment', 'Out-File', 'Set-Content', 'Add-Content', 'Export-', 'WriteAll', 'Start-Transcript', 'Invoke-WebRequest', 'Invoke-RestMethod')) {
                $TestSource | Should -Not -Match $pattern
            }
        }
    }
}
