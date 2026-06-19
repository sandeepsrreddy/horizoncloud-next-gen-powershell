---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Remove-HCSPreInstalledApplication
---

# Remove-HCSPreInstalledApplication

## SYNOPSIS

Removes pre-installed applications from a Pool Group by ACS ID.

## SYNTAX

### __AllParameterSets

```
Remove-HCSPreInstalledApplication [[-OrgId] <string>] [-PoolGroupId] <string>
 [-SourcePoolId] <string> [-AcsId] <string[]> [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Remove-HCSPreInstalledApplication cmdlet removes one or more installed applications
from a Pool Group via a PATCH request.
Each provided AcsId is validated against the
applications currently in the source pool — IDs not found are reported and skipped.

## EXAMPLES

### EXAMPLE 1

Remove-HCSPreInstalledApplication -PoolGroupId "699736406808cbba4425ccff" -SourcePoolId "69971d8c45816e21a1d9b595" -AcsId "6997201c78cfdd010274e2ea"

### EXAMPLE 2

Remove-HCSPreInstalledApplication -PoolGroupId "699736406808cbba4425ccff" -SourcePoolId "69971d8c45816e21a1d9b595" -AcsId @("6997201c78cfdd010274e2ea","6997201c78cfdd010274e2f3","6997201c78cfdd010274e2f4")

### EXAMPLE 3

Remove-HCSPreInstalledApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "699736406808cbba4425ccff" -SourcePoolId "69971d8c45816e21a1d9b595" -AcsId "6997201c78cfdd010274e2ea" -WhatIf

## PARAMETERS

### -AcsId

One or more ACS IDs of the applications to remove.
Each ID is validated against the source pool.
IDs not found in the source pool are reported and skipped.

```yaml
Type: System.String[]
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

The ID of the Pool Group to remove applications from.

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

### -SourcePoolId

The Pool ID that the applications belong to.
Used for both AcsId validation and as the templateId in the payload.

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

