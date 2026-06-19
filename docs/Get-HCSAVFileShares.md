---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAVFileShares
---

# Get-HCSAVFileShares

## SYNOPSIS

Retrieves APP VOLUMES File Share details.

## SYNTAX

### __AllParameterSets

```
Get-HCSAVFileShares [[-ProviderInstanceId] <string>] [[-OrgId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves AppVolumes file share details for a specified provider instance. The ProviderInstanceId parameter is mandatory and identifies the specific infrastructure provider where the file shares are configured. This cmdlet helps inventory and manage file share resources within your AppVolume environment.

## EXAMPLES

### EXAMPLE 1

# Retrieve file shares for a specific provider instance
Get-HCSAVFileShares -ProviderInstanceId 672bxxxxxx4exxd

### EXAMPLE 2

# Retrieve file shares and display in table format
Get-HCSAVFileShares -ProviderInstanceId 672bxxxxxx4exxd | Format-Table -AutoSize

## PARAMETERS

### -OrgId

Optinal Parameter, Org ID will be retrieved from the token itself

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

### -ProviderInstanceId

Provide the ProviderInstanceId to retrieve the file shares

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

