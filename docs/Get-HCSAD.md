---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAD
---

# Get-HCSAD

## SYNOPSIS

Gets the Active Directory details.

## SYNTAX

### __AllParameterSets

```
Get-HCSAD [[-orgId] <string>] [[-reportedStatus] <bool>] [-Status] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves information about the Active Directory configured with next-gen.
Provides additional details about the Active Directory, Bind accounts, Join account, and its current status when using the reportedStatus parameter.

## EXAMPLES

### EXAMPLE 1

Get-HCSAD

### EXAMPLE 2

Get-HCSAD -orgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 3

Get-HCSAD  -reportedStatus $true

### EXAMPLE 4

# Get the current status of multiple Active Directory Domains

$ADStatus=(Get-HCSAD -reportedStatus $true).reportedStatus
    $ADStatus

    $ADStatus."6450eb6b5d91f6xxxxxx"

## PARAMETERS

### -orgId

The long orgId of the organization.
Input this value to filter results by organization.
If `-OrgId` is not supplied, the cmdlet resolves the organization from the validated AccessToken (the `orgId` claim or equivalent); if the token does not contain an organization identifier the cmdlet returns an error.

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

### -reportedStatus

Boolean to indicate if the expanded Active Directory status should be reported.
Defaults to $true.

```yaml
Type: System.Boolean
DefaultValue: True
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

### -Status

{{ Fill Status Description }}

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

