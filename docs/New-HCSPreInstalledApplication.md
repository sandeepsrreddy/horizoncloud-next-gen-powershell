---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSPreInstalledApplication
---

# New-HCSPreInstalledApplication

## SYNOPSIS

Adds pre-installed applications from a source Pool to a Pool Group by Application ID.

## SYNTAX

### __AllParameterSets

```
New-HCSPreInstalledApplication [[-OrgId] <string>] [-PoolGroupId] <string> [-SourcePoolId] <string>
 [-AcsId] <string[]> [[-DisplayName] <string[]>] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The New-HCSPreInstalledApplication cmdlet retrieves installed applications from a source Pool
using Get-HCSApplication and adds the specified application(s) to the Pool Group via a PATCH request.
One or more Application IDs (AcsId) must be provided.
Each ID is validated against the source pool's
applications — missing IDs are reported and skipped; valid ones are added.

## EXAMPLES

### EXAMPLE 1

New-HCSPreInstalledApplication -PoolGroupId "69a0fdd8a20a2aae5ed93863" -SourcePoolId "69a0fcf7601728eab36c0c79" -AcsId "abc123"

### EXAMPLE 2

New-HCSPreInstalledApplication -PoolGroupId "69a0fdd8a20a2aae5ed93863" -SourcePoolId "69a0fcf7601728eab36c0c79" -AcsId @("abc123", "def456", "ghi789")

### EXAMPLE 3

New-HCSPreInstalledApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "69a0fdd8a20a2aae5ed93863" -SourcePoolId "69a0fcf7601728eab36c0c79" -AcsId "abc123"

## PARAMETERS

### -AcsId

One or more ACS IDs of the applications to add.
Each ID is validated against the source pool.
IDs not found in the source pool are skipped with an error message.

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

### -DisplayName

Optional.
One or more application display names to additionally filter by after AcsId matching.
When -DisplayName is specified, only a single -AcsId value is accepted.

```yaml
Type: System.String[]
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

The ID of the Pool Group to add applications to.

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

The Pool ID to retrieve applications from.
Applications discovered in this pool will be added to the Pool Group.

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

