---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSEdge
---

# Get-HCSEdge

## SYNOPSIS

Retrieves Edge details for the specified OrgId.

## SYNTAX

### OrgId (Default)

```
Get-HCSEdge [-OrgId <string>] [-reportedStatus <bool>] [-EdgeDeploymentId <string>] [-DeviceStatus]
 [-SSOStatus] [-OverallStatus] [-Summary] [-ExportFriendly] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

This cmdlet fetches information about the edges deployed in a next-gen environment.
 
It may also provide additional insights regarding edge properties and their current status based on the `reportedStatus` parameter.
When the orgId isn't mentioned , accesstoken orgId will be considered to provide the information

## EXAMPLES

### EXAMPLE 1

Get-HCSEdge

### EXAMPLE 2

Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 3

Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true

### EXAMPLE 4

# Get Overall Status of Edges in the specific Org

Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true| select Name,@{N="OverAll Status";E={$_.status}},@{N="Environment";E={$_.providerLabel}},@{N="Cloud Connectivity";E={$_.reportedStatus.deviceConnectionDetails.deviceStatus}}

# Get Edge Module Status

Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true | select name,@{n='ADModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "ad-module"){$rs.moduleStatus}}}},@{n='UAGModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "sg-uag-module"){$rs.moduleStatus}}}},@{n='AVModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "av-azure-module"){$rs.moduleStatus}}}},@{n='InfraAzureModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "infra-azure-module"){$rs.moduleStatus}}}},@{n='AgentModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "agent-module"){$rs.moduleStatus}}}} | ft

# Get SSO Status

Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-002a5ed2db92 -reportedStatus $true | Select Name,@{N="SSOName";E={$_.ssoConfigurations.name}},@{N="SSOcaMode";E={$_.ssoConfigurations.caMode}},@{N="SSOcaType";E={$_.ssoConfigurations.caType}},@{N="SSO Status";E={$_.ssoConfigurations.status.message}} | ft

# Edge Modules status in a table format
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -DeviceStatus

# SSO Details in a table format
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -SSOStatus

# Edge Overall Summary in a table format
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -OverallStatus

# Export Edge Device Status to CSV
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -DeviceStatus -ExportFriendly | Export-Csv -Path "edge-device-status.csv" -NoTypeInformation

# Export SSO Status to CSV
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -SSOStatus -ExportFriendly | Export-Csv -Path "edge-sso-status.csv" -NoTypeInformation

# Export Overall Status to CSV
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -OverallStatus -ExportFriendly | Export-Csv -Path "edge-overall-status.csv" -NoTypeInformation

# Detailed summary for all edges
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary

# Detailed summary for a specific edge
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -EdgeDeploymentId 677fa6f30ab0067dc606ad25 -Summary

# Export Summary to CSV
Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "edge-summary.csv" -NoTypeInformation

## PARAMETERS

### -DeviceStatus

When specified, returns a summary of the Edge Module Status in a table format.
This switch is only supported when -EdgeDeploymentId is NOT provided.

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

### -EdgeDeploymentId

The unique identifier for the Edge deployment.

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

### -ExportFriendly

When used with DeviceStatus, SSOStatus, OverallStatus, or Summary, returns objects suitable for CSV export instead of formatted table output.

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
Please copy and input the OrgId into this parameter.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: OrgId
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OverallStatus

When specified, returns a summary of the Edge Overall Status in a table format.
This switch is will not provided CloudConnectivity details when  -EdgeDeploymentId is specified.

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

### -reportedStatus

A Boolean value.
When set to $true, it retrieves the current status of the Edge.
ReportedStatus details will not be shown when Get-HCSEdge is called with - EdgeDeploymentId  parameter.

```yaml
Type: System.Boolean
DefaultValue: True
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

### -SSOStatus

When specified, returns a summary of the Edge SSO Status in a table format.
This switch is only supported when -EdgeDeploymentId is NOT provided.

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

### -Summary

When specified, returns a detailed property-by-property summary for each Edge including deployment type, networking, proxy, and resource tag details.
Supports -ExportFriendly for CSV export.
Compatible with -EdgeDeploymentId.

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

