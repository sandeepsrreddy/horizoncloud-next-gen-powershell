---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSPoolGroupApplications
---

# Get-HCSPoolGroupApplications

## SYNOPSIS

Retrieves applications assigned to a Pool Group.

## SYNTAX

### __AllParameterSets

```
Get-HCSPoolGroupApplications [[-OrgId] <string>] [-PoolGroupId] <string> [-Detailed]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Get-HCSPoolGroupApplications cmdlet retrieves all applications configured in a specified
Pool Group.
By default, returns a flat summary of key fields.
Use -Detailed to get the full
raw API response objects including icons, registered extensions, and all metadata.

## EXAMPLES

### EXAMPLE 1

Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff"

### EXAMPLE 2

Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff" | Format-Table -AutoSize

### EXAMPLE 3

Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff" -Detailed

### EXAMPLE 4

# Filter only INSTALLED_POOL apps
Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff" | Where-Object { $_.ApplicationType -eq "INSTALLED_POOL" }

### EXAMPLE 5

Get-HCSPoolGroupApplications -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "699736406808cbba4425ccff"

## PARAMETERS

### -Detailed

When specified, returns the complete raw API response objects for each application entry.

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

The ID of the Pool Group to retrieve applications for.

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

