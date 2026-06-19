---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSUAGDeployment
---

# New-HCSUAGDeployment

## SYNOPSIS

Creates a new UAG deployment in a next-gen Horizon Cloud org.

## SYNTAX

### JsonInput

```
New-HCSUAGDeployment [[-JsonFilePath] <string>] [-UagName <string>] [-Description <string>]
 [-UagType <string>] [-DeploymentType <string>] [-ProviderId <string>] [-CertificateType <string>]
 [-Certificate <string>] [-CertficatePassword <string>] [-DmzSubnet <psobject>]
 [-ManagementSubnet <psobject>] [-VMSubnet <psobject>] [-NumberOfGateways <int>]
 [-InternalFQDN <string>] [-ExternalFQDN <string>] [-BlastPort <int>] [-OrgId <string>]
 [-VMSku <string>] [-ManualPublicIP <string>] [-NtpServers <string[]>] [-resourceTags <string[]>]
 [-proxyName <string>] [-proxyHost <string>] [-proxyPort <int>] [-proxyType <string>]
 [-proxyCertificate <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates a new UAG deployment with the provided parameters.
If a JSON payload file is provided via -JsonFilePath, all other parameters are ignored.
Otherwise, the following mandatory parameters are required:
    OrgId, UagName, UagType, DeploymentType, ProviderId, ManagementSubnet, VMSubnet, CertificateType, Certificate
For EXTERNAL and INTERNAL_AND_EXTERNAL UAG types, DmzSubnet and ExternalFQDN are also required.
For INTERNAL_AND_EXTERNAL, InternalFQDN is optional — it defaults to ExternalFQDN if omitted.

## EXAMPLES

### EXAMPLE 1

# UAG creation from a JSON file
New-HCSUAGDeployment -JsonFilePath "C:/temp/new-uag-01.json" -Verbose

### EXAMPLE 2

# External UAG with Advanced load balancing
New-HCSUAGDeployment `
    -OrgId f9b98412-658b-45db-a06b-000000000000 `
    -UagName "Test-UAG-01" `
    -UagType EXTERNAL `
    -DeploymentType Advanced `
    -ProviderId 672a1e7xxxxxxx `
    -NumberOfGateways 2 `
    -BlastPort 8443 `
    -VMSku "Standard_A4_v2" `
    -ExternalFQDN "testuag.example.com" `
    -DmzSubnet $dmz `
    -ManagementSubnet $management `
    -VMSubnet $vdi `
    -CertificateType PEM `
    -Certificate $certificate `
    -NtpServers @("pool.ntp.org") `
    -Verbose

### EXAMPLE 3

# Internal + External UAG with Basic load balancing and resource tags
New-HCSUAGDeployment `
    -OrgId f9b98412-658b-45db-a06b-000000000000 `
    -UagName "HorizonDaas-Entra-WestUS2" `
    -UagType INTERNAL_AND_EXTERNAL `
    -DeploymentType Basic `
    -ProviderId 697eff5dd5c0216ae7b0eedd `
    -ExternalFQDN "uag.example.com" `
    -DmzSubnet $dmz -ManagementSubnet $management -VMSubnet $vdi `
    -CertificateType PFX -Certificate $cert -CertficatePassword "Welcome1!" `
    -resourceTags @("Domain=example.com") `
    -Verbose

## PARAMETERS

### -BlastPort

Blast TCP port.
Allowed values: 443.
8443 (default).

```yaml
Type: System.Int32
DefaultValue: 8443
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

### -CertficatePassword

Certificate password.
Required when CertificateType is PFX.

```yaml
Type: System.String
DefaultValue: ''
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

### -Certificate

SSL certificate content (Base64 string for PFX, or PEM-formatted string for PEM).
For PEM format, refer to: https://docs.omnissa.com/bundle/UnifiedAccessGatewayDeployandConfigureV2406/page/ConvertCertificateFilestoOne-LinePEMFormat.html

```yaml
Type: System.String
DefaultValue: ''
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

### -CertificateType

SSL certificate format.
Allowed values: PEM, PFX.

```yaml
Type: System.String
DefaultValue: ''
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

### -DeploymentType

Load balancer distribution mode.
Basic    → SOURCE_IP_AFFINITY (session affinity by source IP)
Advanced → ROUND_ROBIN (distribute sessions across gateways)

```yaml
Type: System.String
DefaultValue: ''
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

### -Description

Optional description for the UAG deployment.
Defaults to empty string.

```yaml
Type: System.String
DefaultValue: ''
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

### -DmzSubnet

DMZ subnet object (required for EXTERNAL and INTERNAL_AND_EXTERNAL UAG types).
Use Get-HCSSubnets to retrieve: $dmz = Get-HCSSubnets ...
| Where-Object { $_.id -match "dmz" }

```yaml
Type: System.Management.Automation.PSObject
DefaultValue: ''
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

### -ExternalFQDN

External FQDN for the UAG.
Required for EXTERNAL and INTERNAL_AND_EXTERNAL types.

```yaml
Type: System.String
DefaultValue: ''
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

### -InternalFQDN

Internal FQDN for the UAG.
Required for INTERNAL type.
Optional for INTERNAL_AND_EXTERNAL
(defaults to ExternalFQDN if not provided).

```yaml
Type: System.String
DefaultValue: ''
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

### -JsonFilePath

Path to a JSON file containing the full UAG deployment payload.
When specified, all other parameters are ignored.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: JsonInput
  Position: 0
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ManagementSubnet

Management subnet object (required for all UAG types).
Use Get-HCSSubnets to retrieve: $mgmt = Get-HCSSubnets ...
| Where-Object { $_.id -match "management" }

```yaml
Type: System.Management.Automation.PSObject
DefaultValue: ''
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

### -ManualPublicIP

Optional static public IP address to assign to the load balancer (use when a firewall owns the public IP).

```yaml
Type: System.String
DefaultValue: ''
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

### -NtpServers

Optional array of NTP server hostnames or IPs.
Example: @("pool.ntp.org")

```yaml
Type: System.String[]
DefaultValue: '@()'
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

### -NumberOfGateways

Number of UAG instances to deploy.
Default is 2.
Maximum is 10.

```yaml
Type: System.Int32
DefaultValue: 2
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

### -OrgId

The long OrgId for the organization.
If not provided, it is derived from the Access Token context.

```yaml
Type: System.String
DefaultValue: ''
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

### -ProviderId

Provider instance ID.
Use Get-HCSProvider to retrieve valid IDs.

```yaml
Type: System.String
DefaultValue: ''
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

### -proxyCertificate

Optional proxy trusted certificate.

```yaml
Type: System.String
DefaultValue: ''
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

### -proxyHost

Optional proxy server hostname or IP.

```yaml
Type: System.String
DefaultValue: ''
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

### -proxyName

Optional proxy configuration name.

```yaml
Type: System.String
DefaultValue: ''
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

### -proxyPort

Optional proxy server port.

```yaml
Type: System.Int32
DefaultValue: 0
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

### -proxyType

Optional proxy protocol.
Allowed values: HTTP, HTTPS.
Default is HTTP.

```yaml
Type: System.String
DefaultValue: HTTP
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

### -resourceTags

Optional Azure resource tags as Key=Value strings.
Example: @("Environment=Production", "Team=Platform")

```yaml
Type: System.String[]
DefaultValue: '@()'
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

### -UagName

Name of the UAG deployment (max 64 characters).

```yaml
Type: System.String
DefaultValue: ''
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

### -UagType

UAG access type.
Allowed values: EXTERNAL, INTERNAL, INTERNAL_AND_EXTERNAL.

```yaml
Type: System.String
DefaultValue: ''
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

### -VMSku

Azure VM SKU for UAG instances.
Default is Standard_A4_v2.

```yaml
Type: System.String
DefaultValue: Standard_A4_v2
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

### -VMSubnet

Desktop/VM subnet object (required for all UAG types).
Use Get-HCSSubnets to retrieve: $vdi = Get-HCSSubnets ...
| Where-Object { $_.id -match "vdi" }

```yaml
Type: System.Management.Automation.PSObject
DefaultValue: ''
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

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable,
-InformationAction, -InformationVariable, -OutBuffer, -OutVariable, -PipelineVariable,
-ProgressAction, -Verbose, -WarningAction, and -WarningVariable. For more information, see
[about_CommonParameters](https://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

