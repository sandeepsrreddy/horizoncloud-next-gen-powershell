---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSUAGDeployment
---

# Set-HCSUAGDeployment

## SYNOPSIS

Updates an existing UAG deployment.

## SYNTAX

### __AllParameterSets

```
Set-HCSUAGDeployment [[-OrgId] <string>] [[-Id] <string>] [[-Name] <string>]
 [[-Description] <string>] [[-UagType] <string>] [[-NumberOfGateways] <int>]
 [[-InternalFQDN] <string>] [[-ExternalFQDN] <string>] [[-BlastPort] <int>]
 [[-NtpServers] <string[]>] [[-CertificateType] <string>] [[-CertificatePath] <string>]
 [[-CertficatePassword] <securestring>] [[-VMSku] <string>] [[-ProviderId] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Updates one or more properties of an existing UAG deployment via PATCH.
Supports pipeline input from Get-HCSUAGDeployment (use -UAGDeploymentId to ensure a single object is returned).
Can also be called directly by providing -OrgId and -Id.
At least one updatable parameter must be specified.
Certificate is validated using Get-HCSUAGCertificateValidation before patching.

## EXAMPLES

### EXAMPLE 1

# Update UAG name via pipeline
Get-HCSUAGDeployment -UAGDeploymentId abc-123 | Set-HCSUAGDeployment -Name "New-UAG-Name"

### EXAMPLE 2

# Update description directly
Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -Description "Updated description"

### EXAMPLE 3

# Update certificate (PFX)
$pwd = ConvertTo-SecureString "CertPassword" -AsPlainText -Force
Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -CertificateType PFX -CertificatePath "C:\certs\uag.pfx" -CertficatePassword $pwd

### EXAMPLE 4

# Update NTP servers
Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -NtpServers @("pool.ntp.org")

### EXAMPLE 5

# Clear NTP servers
Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -NtpServers @()

### EXAMPLE 6

# Update blast port and number of gateways
Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -BlastPort 443 -NumberOfGateways 3

## PARAMETERS

### -BlastPort

Blast TCP port.
Allowed values: 443, 8443.

```yaml
Type: System.Int32
DefaultValue: 0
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

### -CertficatePassword

SecureString password for PFX certificates.
Usage: $secpasswd = ConvertTo-SecureString "yourpassword" -AsPlainText -Force

```yaml
Type: System.Security.SecureString
DefaultValue: ''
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

### -CertificatePath

Path to the certificate file (PEM or PFX).
Required when -CertificateType is specified.

```yaml
Type: System.String
DefaultValue: ''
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

### -CertificateType

SSL certificate format.
Allowed values: PEM, PFX.
Requires -CertificatePath.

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

### -Description

New description for the UAG deployment.

```yaml
Type: System.String
DefaultValue: ''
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

### -ExternalFQDN

New external FQDN (maps to API field 'fqdn').
Not valid when UagType is INTERNAL.

```yaml
Type: System.String
DefaultValue: ''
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

### -Id

The unique UAG deployment ID.
Accepts pipeline input from Get-HCSUAGDeployment.
Use Get-HCSUAGDeployment to retrieve valid IDs.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 1
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -InternalFQDN

New internal FQDN.
Not valid when UagType is EXTERNAL.

```yaml
Type: System.String
DefaultValue: ''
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

### -Name

New display name for the UAG deployment.

```yaml
Type: System.String
DefaultValue: ''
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

### -NtpServers

One or more NTP server hostnames or IPs.
Pass an empty array @() to clear NTP settings.
Example: @("pool.ntp.org", "time.windows.com")

```yaml
Type: System.String[]
DefaultValue: ''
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

### -NumberOfGateways

Updated number of UAG gateway instances.
Valid range: 2–10.

```yaml
Type: System.Int32
DefaultValue: 0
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

### -OrgId

The OrgId of the organization.
Accepts pipeline input from Get-HCSUAGDeployment.
If not provided directly, it is derived from the token context.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProviderId

Provider instance ID.
Required when -VMSku is specified (used to validate the SKU).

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

### -UagType

UAG access type to update.
Allowed values: EXTERNAL, INTERNAL, INTERNAL_AND_EXTERNAL.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 4
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VMSku

Updated Azure VM SKU for UAG instances.
Requires -ProviderId for validation.

```yaml
Type: System.String
DefaultValue: ''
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

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable,
-InformationAction, -InformationVariable, -OutBuffer, -OutVariable, -PipelineVariable,
-ProgressAction, -Verbose, -WarningAction, and -WarningVariable. For more information, see
[about_CommonParameters](https://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.String

{{ Fill in the Description }}

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

