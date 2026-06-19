---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSUAGDeployment
---

# Get-HCSUAGDeployment

## SYNOPSIS

Retrieves UAG deployment details.

## SYNTAX

### __AllParameterSets

```
Get-HCSUAGDeployment [[-OrgId] <string>] [[-UAGDeploymentId] <string>] [-Summary] [-ExportFriendly]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves information about UAG deployments in the next-gen Horizon Cloud environment.
When OrgId is not provided, it is automatically derived from the Access Token context.
Use -UAGDeploymentId to retrieve a specific UAG, or omit it to retrieve all UAGs in the org.
Use -Summary for a consolidated view of key UAG properties.
Use -ExportFriendly with -Summary to return flat objects suitable for Export-Csv.

## EXAMPLES

### EXAMPLE 1

Get-HCSUAGDeployment

Returns all UAG deployments.
OrgId is derived from the Access Token automatically.

### EXAMPLE 2

Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000

Returns all UAG deployments for the specified org.

### EXAMPLE 3

Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -UAGDeploymentId abc-123

Returns a specific UAG deployment.

### EXAMPLE 4

# Detailed summary for all UAGs
Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary

### EXAMPLE 5

# Detailed summary for a specific UAG
Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -UAGDeploymentId abc-123 -Summary

### EXAMPLE 6

# Export UAG summary to CSV
Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "uag-summary.csv" -NoTypeInformation

### EXAMPLE 7

# Get UAG basic / limited details
Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 | Select-Object Name, @{N="Deployment Type";E={$_.type}}, @{N="Environment";E={$_.providerLabel}}, status, @{N="UAG URL";E={$_.fqdn}}, @{N="UAG Cert Expiry";E={$_.sslCertificateTo.expiryDate}} | Format-Table -AutoSize

### EXAMPLE 8

# Get UAG health status
$uag = Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000

# Load Balancer status
$uag.reportedProperties | Select-Object uagDeploymentId, reportedLoadBalancerDetails

# Per-gateway health details
$uag.reportedProperties.reportedGatewayDetails

## PARAMETERS

### -ExportFriendly

When used with -Summary, returns flat PSCustomObjects suitable for Export-Csv
instead of formatted console output.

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

### -OrgId

The long OrgId for the organization.
If not provided, it is automatically derived from the Access Token context.
Accepts pipeline input by property name.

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

### -Summary

Displays a consolidated summary of key UAG deployment properties including status,
access type, deployment type, FQDNs, certificate, NTP, LB IPs, and more.
Supports -ExportFriendly for CSV export.
Compatible with -UAGDeploymentId.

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

### -UAGDeploymentId

The unique identifier of a specific UAG deployment.
If omitted, all UAG deployments for the org are returned.
Accepts pipeline input by property name.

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

