---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAvAppShortcuts
---

# Get-HCSAvAppShortcuts

## SYNOPSIS

Retrieves all AV App Shortcuts for a specific org.

## SYNTAX

### __AllParameterSets

```
Get-HCSAvAppShortcuts [[-OrgId] <string>] [[-Include_Application] <bool>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves all AppVolume application shortcuts configured for a specific organization. This cmdlet can optionally include full application details for each shortcut when needed. Application shortcuts provide quick access to published applications within your AppVolume infrastructure.

## EXAMPLES

### EXAMPLE 1

# Retrieve all app shortcuts for the specified organization
Get-HCSAvAppShortcuts -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

# Retrieve app shortcuts with complete application details included
Get-HCSAvAppShortcuts -OrgId f9b98412-658b-45db-a06b-000000000000 -Include_Application $true

## PARAMETERS

### -Include_Application

When $true, includes full application details in each shortcut.
Default: $false.
Set to $true only when application details are needed — note this is slower.

```yaml
Type: System.Boolean
DefaultValue: False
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

### -OrgId

Long OrgId of the organization.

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

