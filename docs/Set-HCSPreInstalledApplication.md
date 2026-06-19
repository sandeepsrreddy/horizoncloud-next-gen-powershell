---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSPreInstalledApplication
---

# Set-HCSPreInstalledApplication

## SYNOPSIS

Updates the DisplayName of a pre-installed application in a Pool Group.

## SYNTAX

### __AllParameterSets

```
Set-HCSPreInstalledApplication [[-OrgId] <string>] [-PoolGroupId] <string> [-AcsId] <string>
 [-DisplayName] <string> [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Set-HCSPreInstalledApplication cmdlet updates the displayName of one or more installed
applications in a Pool Group.
Other required payload fields (applicationType, templateIds,
appTemplateProperties) are automatically retrieved from Get-HCSPoolGroupApplications.
Only INSTALLED_POOL type applications can be updated with this cmdlet.

## EXAMPLES

### EXAMPLE 1

Set-HCSPreInstalledApplication -PoolGroupId "699736406808cbba4425ccff" -AcsId "6997201c78cfdd010274e2dd" -DisplayName "Character Map - Test"

### EXAMPLE 2

Set-HCSPreInstalledApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "699736406808cbba4425ccff" -AcsId "6997201c78cfdd010274e2dd" -DisplayName "My App"

### EXAMPLE 3

Set-HCSPreInstalledApplication -PoolGroupId "699736406808cbba4425ccff" -AcsId "6997201c78cfdd010274e2dd" -DisplayName "Character Map - Test" -WhatIf

## PARAMETERS

### -AcsId

The ACS ID of the application to update.
Only a single AcsId is accepted per call.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 2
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

### -DisplayName

The new display name to set for the application.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 3
  IsRequired: true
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

The ID of the Pool Group containing the application to update.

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

## RELATED LINKS

{{ Fill in the related links here }}

