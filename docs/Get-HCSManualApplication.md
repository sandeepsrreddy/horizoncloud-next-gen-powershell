---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSManualApplication
---

# Get-HCSManualApplication

## SYNOPSIS

Retrieves manually published applications for an organization.

## SYNTAX

### __AllParameterSets

```
Get-HCSManualApplication [[-OrgId] <string>] [[-PoolGroupId] <string>] [-ExcludeInUse] [-Detailed]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Get-HCSManualApplication cmdlet retrieves all manually created applications in
the Omnissa Horizon next-gen app-management service.
By default, returns all apps including those already assigned to a Pool Group.
Use -ExcludeInUse to list only apps that are not yet assigned to any Pool Group.
Use -Detailed to get the full raw API response objects.

## EXAMPLES

### EXAMPLE 1

# List all manual apps in the org
Get-HCSManualApplication

### EXAMPLE 2

# List only manual apps NOT yet assigned to any Pool Group
Get-HCSManualApplication -ExcludeInUse

### EXAMPLE 3

# List manual apps assigned to a specific Pool Group
Get-HCSManualApplication -PoolGroupId "697b16aa5ea894d28bf877fd"

### EXAMPLE 4

# Full raw details
Get-HCSManualApplication -Detailed

### EXAMPLE 5

Get-HCSManualApplication -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 6

Get-HCSManualApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "697b16aa5ea894d28bf877fd" -ExcludeInUse | Format-Table -AutoSize

## PARAMETERS

### -Detailed

When specified, returns the full raw API response objects including icons, appSpecDetails,
poolGroupId and all metadata fields.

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

### -ExcludeInUse

When specified, excludes applications that are already assigned to a Pool Group.
Maps to exclude_in_use=true in the API query.
Default: returns all apps (exclude_in_use=false).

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

The long OrgId of the organization.
If omitted, the value is derived from the current access token.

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

### -PoolGroupId

Optional.
When specified, filters results to manual applications belonging to the given Pool Group.
Maps to pool_group_id in the API query.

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

