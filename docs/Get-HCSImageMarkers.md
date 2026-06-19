---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSImageMarkers
---

# Get-HCSImageMarkers

## SYNOPSIS

Retrieves ImageMaker details of a specific Image

## SYNTAX

### __AllParameterSets

```
Get-HCSImageMarkers [[-ImageId] <string>] [[-InputObject] <psobject>] [-OrgId <string>]
 [-MarkerId <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves image marker details for a specific image in your next-gen environment. Image markers identify specific deployment points for image versions. This cmdlet supports pipeline input from Get-HCSImages for automated workflows and filtering by specific marker identifiers.

## EXAMPLES

### EXAMPLE 1

Get-HCSImageMarkers -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65

### EXAMPLE 2

Get-HCSImageMarkers -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -MarkerId 67h67y089f3c5

### EXAMPLE 3

# Pipeline example: fetch markers for an image id streamed from Get-HCSImages
Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageMarkers

### EXAMPLE 4

# Pipeline example: extract ids and fetch markers
Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000 | Select-Object -ExpandProperty id | Get-HCSImageMarkers

## PARAMETERS

### -ImageId

Please specify the ImageId for which you need to retrieve the Image Maker Information.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- Id
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -InputObject

{{ Fill InputObject Description }}

```yaml
Type: System.Management.Automation.PSObject
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -MarkerId

Please specify the MarkerId for which you need to retrieve check the image details.

```yaml
Type: System.String
DefaultValue: ''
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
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

### System.String

{{ Fill in the Description }}

### System.Management.Automation.PSObject

{{ Fill in the Description }}

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

