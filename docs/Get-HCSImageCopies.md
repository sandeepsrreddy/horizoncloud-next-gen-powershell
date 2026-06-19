---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSImageCopies
---

# Get-HCSImageCopies

## SYNOPSIS

Retrieves ImageCopies details of specific or all the images in a specific org

## SYNTAX

### __AllParameterSets

```
Get-HCSImageCopies [[-OrgId] <string>] [[-ImageId] <string>] [[-VersionId] <string>]
 [[-CopyId] <string>] [[-ProviderInstanceId] <string>] [[-Generation_type] <string>]
 [[-Include_Catalog_Details] <bool>] [[-LimitedOutput] <bool>] [[-InputObject] <psobject>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves detailed information about image copies created for specific or all images in your organization. You can filter results by ImageId, VersionId, CopyId, provider instance, or generation type for targeted queries. Supports optional catalog details and limited output formats for reporting and inventory purposes.

## EXAMPLES

### EXAMPLE 1

Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65

### EXAMPLE 3

Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -VersionId 67h67y089f3c5

### EXAMPLE 4

Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -VersionId 67h67y089f3c5 -LimitedOutput $true

### EXAMPLE 5

# Pipeline example: fetch image copies by piping an image id
Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageCopies

## PARAMETERS

### -CopyId

Please specify the CopyId for which you need to retrieve the ImageCopies.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 3
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Generation_type

{{ Fill Generation_type Description }}

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 5
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ImageId

Please specify the ImageId for which you need to retrieve the ImageCopies.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- Id
ParameterSets:
- Name: (All)
  Position: 1
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Include_Catalog_Details

{{ Fill Include_Catalog_Details Description }}

```yaml
Type: System.Boolean
DefaultValue: False
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 6
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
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
  Position: 8
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -LimitedOutput

parameter accepts a boolean value of $true or $false as input.
When set to $true, limited output will be provided

```yaml
Type: System.Boolean
DefaultValue: False
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 7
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
  Position: 0
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProviderInstanceId

{{ Fill ProviderInstanceId Description }}

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- ProviderId
ParameterSets:
- Name: (All)
  Position: 4
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VersionId

Please specify the VersionId for which you need to retrieve the ImageCopies.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 2
  IsRequired: false
  ValueFromPipeline: true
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

