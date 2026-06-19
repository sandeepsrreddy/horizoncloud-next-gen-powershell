---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSSite
---

# Get-HCSSite

## SYNOPSIS

Retrieves site details from the next-gen organization.

## SYNTAX

### __AllParameterSets

```
Get-HCSSite [-OrgId] <string> [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves all sites configured in your next-gen organization for managing resource associations. Sites associate users or user groups with specific resources to manage end-user connection requests and assign home sites. This cmdlet helps inventory site configurations and their resource assignments.

## EXAMPLES

### EXAMPLE 1

Get-HCSSite -OrgId f9b98412-658b-45db-a06b-000000000000

## PARAMETERS

### -OrgId

The long OrgId for the organization.
Please copy and input the OrgId into this parameter.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 0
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

