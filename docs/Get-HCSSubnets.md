---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSSubnets
---

# Get-HCSSubnets

## SYNOPSIS

Gets Subnets information of a vnet

## SYNTAX

### __AllParameterSets

```
Get-HCSSubnets [[-OrgId] <string>] [-ProviderInstanceId] <string> [-VnetId] <string>
 [[-ProviderName] <string>] [[-Environment] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves subnet information for a specified virtual network within your infrastructure provider. Supports multiple cloud environments including Azure, vSphere, AWS, GCP, and Nutanix. Subnet details include IP address ranges, availability zones, and network configuration required for VM deployment planning.

## EXAMPLES

### EXAMPLE 1

Get-HCSSubnets -OrgId f9b98412-658b-45db-a06b-000000000000 -Environment azure -ProviderId 60009e8c0e2493ed4bf600 -VnetId ""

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
  Position: 3
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VnetId

vnet id can be retrieved from Get-HCSNetworks

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 2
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

