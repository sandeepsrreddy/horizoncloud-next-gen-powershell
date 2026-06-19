---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSSSOConfig
---

# Get-HCSSSOConfig

## SYNOPSIS

Retrieves SSO Configuration details of a specific org

## SYNTAX

### __AllParameterSets

```
Get-HCSSSOConfig [[-OrgId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves all SSO (Single Sign-On) configurations that have been created and configured in your next-gen organization. This includes details about how authentication and identity federation are set up. Use this cmdlet to review SSO settings and validate authentication configurations.

## EXAMPLES

### EXAMPLE 1

Get-HCSSSOConfig -OrgId f9b98412-658b-45db-a06b-000000000000

## PARAMETERS

### -OrgId

Long OrgId of the organization (required).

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

