---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSNetworks
---

# Get-HCSNetworks

## SYNOPSIS

Gets VNET details of a specirfic provider

## SYNTAX

### __AllParameterSets

```
Get-HCSNetworks [[-OrgId] <string>] [-ProviderInstanceId] <string> [[-ProviderName] <string>]
 [[-Preffered] <bool>] [[-Environment] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves virtual network (VNET) details associated with a specific provider in your next-gen environment. This cmdlet supports multiple cloud environments including Azure, vSphere, AWS, GCP, and Nutanix. Optional parameters allow filtering by preferred networks or specific environment types.

## EXAMPLES

### EXAMPLE 1

Get-HCSNetworks -OrgId f9b98412-658b-45db-a06b-000000000000 -Environment azure -ProviderId 60009e8c0e2493ed4bf600 -Preffered $true

### EXAMPLE 2

Get-HCSNetworks -OrgId f9b98412-658b-45db-a06b-000000000000 -Environment azure -ProviderId 60009e8c0e2493ed4bf600 -Preffered $false

## PARAMETERS

### -Environment

Environment Parameter accepts azure or view or vsphere or aws or gcp or nutanix or WINDOWS_365

```yaml
Type: System.String
DefaultValue: azure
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

### -Preffered

The parameter accepts a boolean value of $true or $false as input.
When set to $true, the output will include only the networks that have been selected in the provider.

```yaml
Type: System.Boolean
DefaultValue: False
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
  Position: 1
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProviderName

{{ Fill ProviderName Description }}

```yaml
Type: System.String
DefaultValue: ''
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

