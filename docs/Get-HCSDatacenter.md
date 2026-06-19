---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSDatacenter
---

# Get-HCSDatacenter

## SYNOPSIS

Gets the next-gen datacenter details

## SYNTAX

### __AllParameterSets

```
Get-HCSDatacenter [[-DatacenterId] <string>] [[-VMhubs] <bool>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves datacenter details for your next-gen organization. When used with the optional DatacenterId parameter, it returns information about a specific datacenter. Set the VMhubs parameter to $true to include detailed VMhub configuration information for the selected datacenter.

## EXAMPLES

### EXAMPLE 1

Get-HCSDatacenter

Get-HCSDatacenter -DatacenterId 5ff60e60061ff8900000

Get-HCSDatacenter -DatacenterId 5ff60e60061ff8900000 -VMhubs $true

## PARAMETERS

### -DatacenterId

DatacenterId from the  Get-HCSDatacenter output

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

### -VMhubs

boolean and set to true , returns vmhub details for the specific datacenter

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

