---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSHDEntitlement
---

# Get-HCSHDEntitlement

## SYNOPSIS

Retrieves Helpdesk entitlements for a specific user.

## SYNTAX

### __AllParameterSets

```
Get-HCSHDEntitlement [[-OrgId] <string>] [-UserId] <string> [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves all pool group entitlements assigned to a specific user via the Helpdesk v1 API. The results include pool details, session counts, and information about active machine and session assignments. Use Get-HCSUsers to resolve a username to its corresponding UserId for lookups.

## EXAMPLES

### EXAMPLE 1

Get-HCSHDEntitlement -UserId 203334b5-03a8-48b5-844e-e17094e76ba7

### EXAMPLE 2

Get-HCSHDEntitlement -OrgId 9929988f-17e4-40a6-93cb-3da039f68736 -UserId 203334b5-03a8-48b5-844e-e17094e76ba7

## PARAMETERS

### -OrgId

Long OrgId of the organization.
If omitted, derived from the current access token.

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

### -UserId

The unique user ID (UUID) to retrieve entitlements for.
Use Get-HCSUsers to look up the UserId for a given user name.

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

