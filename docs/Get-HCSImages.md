---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSImages
---

# Get-HCSImages

## SYNOPSIS

Retrieves Image details in a specific org

## SYNTAX

### OrgId (Default)

```
Get-HCSImages [-OrgId <string>] [-ImageId <string>] [-ImageName <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Get-HCSImages cmdlet is utilized to retrieve information about the Images created in next-gen .

When the Get-HCSImages cmdlet is used with OrgID, it will provide details of all the images created in that Org.
Furthermore, when the cmdlet is used with OrgID and ImageID, it retrieves the configured properties of a specific image.

Similarly, when used with OrgID and ImageName, it retrieves the  properties of a specific image.

## EXAMPLES

### EXAMPLE 1

Get-HCSImages

### EXAMPLE 2

Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 3

Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 667500dd39d000023f7d5fd

### EXAMPLE 4

Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000 | select id,name,os,multiSession

Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageName "NextGenImage1"

### EXAMPLE 5

# Pipeline example: fetch markers for a specific image by id
Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageMarkers

### EXAMPLE 6

# Pipeline example: get ids and then fetch markers
Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000 | Select-Object -ExpandProperty id | Get-HCSImageMarkers

### EXAMPLE 7

ImageVersion, marker details
Get-HCSImages -OrgId a2a28b31-dcf6-4e0d-b14e-da26ecccb4d2 -ImageId 67ce7561eb64d31ffc2860c5| Get-HCSImageVersion| select id,@{N="ImageId";E={$_.streamId}},name,@{N="agentversion";E={$_.options.agents.agentversion}},@{N="markerId";E={$_.markers.id}},@{N="markerName";E={$_.markers.name}},status,Description | ft -AutoSize

## PARAMETERS

### -ImageId

Please provide the ImageId for a specific pool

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

### -ImageName

Please provide the ImageName for a specific pool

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
- Name: OrgId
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

