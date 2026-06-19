---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSImageId
---

# Get-HCSImageId

## SYNOPSIS

Retrieves ImageID of a specific image

## SYNTAX

### __AllParameterSets

```
Get-HCSImageId [[-OrgId] <string>] [-ImageName] <string> [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves the unique ImageId for a specific image based on its name. This cmdlet is useful for obtaining the identifier needed for subsequent image operations and queries. The ImageId is a required parameter for many other image management cmdlets.

## EXAMPLES

### EXAMPLE 1

Get-HCSImageId -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageName W10-Image-01

## PARAMETERS

### -ImageName

Please specify the ImageName for which you need to retrieve the ImageId.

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

### -OrgId

Every organization in the next-gen has a long OrgId and a short OrgId.
Kindly copy the long OrgId and input it into this parameter.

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

