---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSPoolGroup
---

# Get-HCSPoolGroup

## SYNOPSIS

Gets the Horizon next-gen Pool Group details.

## SYNTAX

### OrgId (Default)

```
Get-HCSPoolGroup [-OrgId <string>] [-IncludeInternalPools <string>] [-IncludeDisabledPools <string>]
 [-PoolGroupId <string>] [-PoolGroupName <string>] [-PoolId <string[]>] [-Summary] [-ExportFriendly]
 [-Applications] [-Detailed] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves information about the pool groups created in the next-gen system with configured properties.
It can fetch all pool groups details or specific pool group details based on PoolGroup Id.
Use -Summary for a quick overview of pool group metrics.

## EXAMPLES

### EXAMPLE 1

Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId 66a2334g33xxxx

### EXAMPLE 3

# Get summary view of All Pool Groups with key metrics

Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary

### EXAMPLE 4

# Export Pool Group Summary to CSV

Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "poolgroups-summary.csv" -NoTypeInformation

### EXAMPLE 5

# Get applications assigned to a Pool Group
Get-HCSPoolGroup -PoolGroupId "699736406808cbba4425ccff" -Applications

### EXAMPLE 6

# Get full raw application details for a Pool Group
Get-HCSPoolGroup -PoolGroupId "699736406808cbba4425ccff" -Applications -Detailed

### EXAMPLE 7

# Get limited / basic details of All Pool Groups

Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}},@{N="Pool Name";E={$_.templates.name}} | ft -AutoSize

# Get Pool Group Details with PowerPolicy Modes

    Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}},@{N="Pool Name";E={$_.templates.name}},@{N="PowerPolicy Mode";E={$mode=$_.powerPolicy.occupancyPresetMode;if($mode -eq "DISABLED"){"Non-Occupancy"}else{"Occupancy"}}} | ft -AutoSize

# Get Pool Group sessions details

    Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}},@{N="Total Possible Sessions";E={$_.reportedCapacity.provisionedSessions}},@{N="Total Assigned Sessions";E={$_.reportedCapacity.usedSessions}},@{N="Current Active Sessions(Connected+Disconnected)";E={$_.reportedCapacity.consumedSessions}} | ft -AutoSize

## PARAMETERS

### -Applications

When specified, retrieves the applications assigned to the Pool Group.
Requires -PoolGroupId.
Returns a flat summary by default; use -Detailed for the full raw API response.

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

### -Detailed

When used with -Applications, returns the complete raw API response objects for each application entry.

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

### -IncludeDisabledPools

Boolean to include disabled pools in the results.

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

### -IncludeInternalPools

Boolean to include internal pools in the results.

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

### -OrgId

Organization ID (long OrgId).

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

### -PoolGroupId

PoolGroupID for a specific pool group.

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

### -PoolGroupName

PoolGroup Name for a specific pool group.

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

### -PoolId

Provide the poolID(s) of the pool(s) to filter pool groups.

```yaml
Type: System.String[]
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

### -Summary

If specified, returns a summary view with key metrics including sessions, connection details, and SSO status.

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

