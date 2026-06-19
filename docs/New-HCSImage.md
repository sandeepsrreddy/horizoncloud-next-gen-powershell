---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSImage
---

# New-HCSImage

## SYNOPSIS

Import a new marketplace or custom Azure image into HCS imagemgmt.

## SYNTAX

### __AllParameterSets

```
New-HCSImage [-OrgId] <string> [-ProviderInstanceId] <string> [[-ProviderLabel] <string>]
 [[-ImageSource] <string>] [-ImageName] <string> [[-ImageDescription] <string>]
 [[-Markers] <string[]>] [[-VersionType] <string>] [[-VersionSource] <string>] [[-GpuType] <string>]
 [[-OsDisplayName] <string>] [[-OsType] <string>] [[-GenerationType] <string>]
 [[-LicenseType] <string>] [[-Publisher] <string>] [[-Offer] <string>] [-Sku] <string>
 [[-Version] <string>] [[-VmSize] <string>] [[-VNetId] <string>] [[-SubnetId] <string>]
 [[-SecurityType] <string>] [[-SecureBootEnabled] <bool>] [[-VTpmEnabled] <bool>]
 [-AdminUsername] <string> [-AdminPassword] <securestring> [[-CreatePublicIp] <bool>]
 [[-OpenSSHPort] <bool>] [[-IsMultiSession] <bool>] [-ResolveOnly] [-WhatIf] [-Confirm]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates an image stream in the HCS imagemgmt service by importing an
Azure Marketplace, SIG, custom VM, or existing View image.
The cmdlet
validates provided network and VM size parameters against the provider
instance (via `Get-HCSNetworks`, `Get-HCSSubnets`, and `Get-HCSAzureVmSkus`),
resolves and validates SKU identifiers against the provider catalog,
and canonicalizes metadata (Publisher, Offer, Version, OsType,
IsMultiSession, GenerationType, OsDisplayName) when a catalog match is
found.
Use `-ResolveOnly` to emit the resolved metadata without
submitting the import.

## EXAMPLES

### EXAMPLE 1

# Dry-run resolve of a marketplace SKU
New-HCSImage -OrgId <org> -ProviderInstanceId <prov> -ImageName "W11-IMG" -Sku W11-25H2 -ResolveOnly

### EXAMPLE 2

# Import a marketplace image with security settings for multi-session
$adminPassword = ConvertTo-SecureString "SecurePassword123!" -AsPlainText -Force
New-HCSImage -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId "6978a1234567890abcdef001" -ImageName "Windows-Server-2022" -Sku "2022-Datacenter" -AdminUsername "imageadmin" -AdminPassword $adminPassword -IsMultiSession $true -SecurityType "TrustedLaunch" -SecureBootEnabled $true -VTpmEnabled $true

### EXAMPLE 2

# Import a Windows 11 image with explicit VNet and Subnet ARM IDs
New-HCSImage -OrgId <org> -ProviderInstanceId <prov> -ImageName "W11-IMG" -Publisher microsoftwindowsdesktop -Offer windows-11 -Sku win11-25h2-avd -Version 26200.7462.251207 -VmSize Standard_D2_v5 -VNetId "/subscriptions/.../virtualNetworks/HCS_VNET" -SubnetId "/subscriptions/.../subnets/HCS_Subnet" -AdminUsername admin -AdminPassword (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force)

### EXAMPLE 3

# Import using shorthand SKU and let the cmdlet canonicalize metadata
New-HCSImage -OrgId <org> -ProviderInstanceId <prov> -ImageName "W11-IMG" -Sku W11-25H2 -AdminUsername admin -AdminPassword (Read-Host -AsSecureString)

## PARAMETERS

### -AdminPassword

SecureString password for the admin account.
The cmdlet converts the
SecureString to a char array as required by the API.

```yaml
Type: System.Security.SecureString
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 25
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -AdminUsername

Local administrator username to set on the import VM.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 24
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Confirm

Prompts you for confirmation before running the cmdlet.

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: ''
SupportsWildcards: false
Aliases:
- cf
ParameterSets:
- Name: (All)
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -CreatePublicIp

If set `$true` a public IP will be created for the temporary import VM.

```yaml
Type: System.Boolean
DefaultValue: False
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 26
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -GenerationType

Marketplace generation value (`V1` or `V2`).

```yaml
Type: System.String
DefaultValue: V2
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 12
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -GpuType

GPU type for imported VM images.
Allowed values: `NONE`, `AMD`,
`NVIDIA` (default `NONE`).

```yaml
Type: System.String
DefaultValue: NONE
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 9
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ImageDescription

Optional description for the image import.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 5
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ImageName

Human-friendly image name shown in the HCS UI (General Information).

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 4
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ImageSource

Source type for the import.
Supported values: `AZURE_MARKET_PLACE`,
`AZURE_SIG`, `AZURE_CUSTOM_VM`, `VIEW_IMAGES`.
The cmdlet primarily
constructs a Marketplace-shaped payload; other sources are scaffolded.

```yaml
Type: System.String
DefaultValue: AZURE_MARKET_PLACE
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 3
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -IsMultiSession

Indicates whether the image is a multi-session OS image (default:
`$true`).
This may be canonicalized from the provider catalog when
a SKU match is found.

```yaml
Type: System.Boolean
DefaultValue: False
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 28
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -LicenseType

Marketplace license type, e.g.
`Windows_Client` or `Windows_Server`.

```yaml
Type: System.String
DefaultValue: Windows_Client
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 13
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Markers

Array of marker names to attach to the image (default: 'default').

```yaml
Type: System.String[]
DefaultValue: "@('default')"
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 6
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Offer

Marketplace offer id (e.g., `windows-11`).
This may be auto-populated
from the provider catalog when a SKU match is found.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 15
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OpenSSHPort

If `$true` the SSH port will be opened on the import VM.

```yaml
Type: System.Boolean
DefaultValue: False
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 27
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OrgId

The long organization id to use for API calls.
If omitted the cmdlet
will attempt to derive the org id from the current `$env:HCSAccessToken`.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OsDisplayName

Display string for the operating system (shown in the UI), e.g.
'Windows 11 Enterprise multi-session, 25H2, Gen2'.
If a catalog entry
is matched this value may be overridden with the provider's display
name.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 10
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OsType

`WINDOWS` or `LINUX` (default `WINDOWS`).
May be canonicalized from
the provider catalog when available.

```yaml
Type: System.String
DefaultValue: WINDOWS
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 11
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProviderInstanceId

Horizon provider instance id for the target Azure subscription.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 1
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProviderLabel

Provider label (defaults to 'AZURE').

```yaml
Type: System.String
DefaultValue: AZURE
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 2
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Publisher

Marketplace publisher id (e.g., `microsoftwindowsdesktop`).
This may
be auto-populated from the provider catalog when a SKU match is found.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 14
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ResolveOnly

When specified the cmdlet resolves SKU and canonical metadata from the
provider catalog and emits a PSCustomObject with the resolved values
instead of submitting the import request.

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: False
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SecureBootEnabled

Enable UEFI Secure Boot for the import VM (default: `$true`).

```yaml
Type: System.Boolean
DefaultValue: True
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 22
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SecurityType

Boot/security profile type for the VM (`Standard` or `TrustedLaunch`).

```yaml
Type: System.String
DefaultValue: TrustedLaunch
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 21
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Sku

Marketplace SKU identifier or shorthand (e.g., `win11-25h2-avd` or
`W11-25H2`).
The cmdlet attempts to resolve aliases and shorthand
values against the provider catalog and will throw if no match is
found.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 16
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SubnetId

Full ARM resource id of the subnet to use for the import VM,
e.g.
`/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}/subnets/{subnet}`.
The cmdlet validates the subnet is present under the provided VNet
(via `Get-HCSSubnets`).

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 20
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Version

Marketplace version string (example: 26200.7462.251207).
May be
overridden by the provider catalog value.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 17
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VersionSource

Internal version source string used for import.
Defaults to '0.0'.

```yaml
Type: System.String
DefaultValue: 0.0
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 8
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VersionType

Version type for the image stream.
Currently only `MAJOR` is supported.

```yaml
Type: System.String
DefaultValue: MAJOR
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 7
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VmSize

Azure VM size to use for the import VM (example: `Standard_D2_v5`).
The cmdlet validates this value using `Get-HCSAzureVmSkus` and will fail
if the size is not supported.

```yaml
Type: System.String
DefaultValue: Standard_D2_v5
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 18
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VNetId

Full ARM resource id of the virtual network to use for the import VM,
e.g.
`/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}`.
The cmdlet validates this id against the provider's preferred
networks (via `Get-HCSNetworks -Preffered $true`).

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 19
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VTpmEnabled

Enable vTPM for the import VM (default: `$true`).

```yaml
Type: System.Boolean
DefaultValue: True
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 23
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -WhatIf

Runs the command in a mode that only reports what would happen without performing the actions.

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: ''
SupportsWildcards: false
Aliases:
- wi
ParameterSets:
- Name: (All)
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable,
-InformationAction, -InformationVariable, -OutBuffer, -OutVariable, -PipelineVariable,
-ProgressAction, -Verbose, -WarningAction, and -WarningVariable. For more information, see
[about_CommonParameters](https://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

## OUTPUTS

## NOTES

The cmdlet requires a valid access token available in `$env:HCSAccessToken`.
If token expiry is close the cmdlet will ask you to renew the token.


## RELATED LINKS

{{ Fill in the related links here }}

