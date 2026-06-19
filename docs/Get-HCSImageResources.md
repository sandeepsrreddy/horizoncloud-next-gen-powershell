---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSImageResources
---

# Get-HCSImageResources

## SYNOPSIS

Retrieves image source resources from the imagemgmt service

## SYNTAX

### OrgId (Default)

```
Get-HCSImageResources [[-OrgId] <string>] [[-ProviderType] <string>] [[-SourceStream] <string>]
 [-ProviderInstanceId] <string> [[-OsType] <string>] [[-Page] <int>] [[-Size] <int>]
 [[-Sort] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Get-HCSImageResources cmdlet queries the imagemgmt API for image source
entries.
Query string parameters supported are `provider_type`, `source_stream`,
and `provider_instance_id`.
Pagination can be controlled with `-Page` and `-Size`.

## EXAMPLES

### EXAMPLE 1

Get-HCSImageResources -ProviderType AZURE -SourceStream AZURE_MARKET_PLACE -ProviderInstanceId 66eacc4e2e61330d52254409

### EXAMPLE 2

Get-HCSImageResources -ProviderType AZURE -SourceStream AZURE_MARKET_PLACE -ProviderInstanceId 66eacc4e2e61330d52254409 -Page 0 -Size 200 -Sort asc

### EXAMPLE 3

Get-HCSImageResources -ProviderInstanceId 123456789012

## PARAMETERS

### -OrgId

Optional org id.
If not provided the token context will be used where possible.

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

### -OsType

{{ Fill OsType Description }}

```yaml
Type: System.String
DefaultValue: ALL
SupportsWildcards: false
Aliases: []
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

### -Page

Page number (default 0).

```yaml
Type: System.Int32
DefaultValue: 0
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

### -ProviderInstanceId

Provider instance id to filter image sources.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 3
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProviderType

Provider type for the image source (for example: AZURE).

```yaml
Type: System.String
DefaultValue: AZURE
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

### -Size

Page size (default 200).

```yaml
Type: System.Int32
DefaultValue: 200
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

### -Sort

Sort order (default 'asc').

```yaml
Type: System.String
DefaultValue: asc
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

### -SourceStream

Source stream for the image source (for example: AZURE_MARKET_PLACE).

```yaml
Type: System.String
DefaultValue: AZURE_MARKET_PLACE
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 2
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

