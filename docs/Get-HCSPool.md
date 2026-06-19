---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSPool
---

# Get-HCSPool

## SYNOPSIS

Gets the Horizon next-gen Pool details.

## SYNTAX

### OrgId (Default)

```
Get-HCSPool [[-OrgId] <string>] [[-PoolId] <string>] [-Summary] [-ExportFriendly]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves information about the pools created in the next-gen system with configured properties.
It can fetch all pools or specific pool details based on PoolId .

## EXAMPLES

### EXAMPLE 1

Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 66a2334g33xxxx

### EXAMPLE 3

# Get Summary of All Pools in a Table format

Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary
    
# Export Summary to CSV

    Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "pools-summary.csv" -NoTypeInformation

# Get limited / basic details of All Pools

    Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 | select id,name,vmNamePattern,templateType

# Get Pool subnets & available Ip's

    Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,templateType,@{N="Subnet";E={$_.networks.data.name}},@{N="Available IPs";E={$_.networks.data.availableIpAddresses}}|ft

#  The Get-HCSPool function now supports CSV-friendly output when using the -Summary switch.
    Use the -ExportFriendly parameter with -Summary to get objects suitable for CSV export.

    Example:
    Get-HCSPool -OrgId "your-org-id" -Summary -ExportFriendly | Export-Csv -Path "pools-summary.csv" -NoTypeInformation

# Get the Image details used in the Pools with ImageAgentVersion

    Get-HCSPool -OrgId a2a28b31-dcf6-4e0d-b14e-da26ecccb4d2 | Select-Object id,name,@{N='ImageId';E={$_.imageReference.streamId}},@{N='MarkerId';E={$_.imageReference.markerId}},@{N='ImageAgentVersion';E={(Get-HCSImageVersion -OrgId $_.orgId -ImageId $_.imageReference.streamId -VersionId ((Get-HCSImageMarkers -OrgId $_.orgId -ImageId $_.imageReference.streamId -MarkerId $_.imageReference.markerId).versionid)).options.agents.agentversion}}

# Check Hybrid Join status 
  Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 | select id,name,@{N="HybridJoined";E={$_.flags.azureHybridJoinEnabled}} | Sort-Object HybridJoined

## PARAMETERS

### -ExportFriendly

When used with -Summary, returns objects suitable for CSV export instead of formatted table output.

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

Organization ID (long OrgId).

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
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolId

Pool ID for a specific pool.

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
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Summary

If specified, returns a summary of the pool details instead of full details.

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

