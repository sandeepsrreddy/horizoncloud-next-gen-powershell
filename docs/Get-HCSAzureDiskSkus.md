---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAzureDiskSkus
---

# Get-HCSAzureDiskSkus

## SYNOPSIS

Retrieves the Supported Azure Disk SKUs details for a specific Provider.

## SYNTAX

### __AllParameterSets

```
Get-HCSAzureDiskSkus [[-OrgId] <string>] [-ProviderInstanceId] <string> [-VmSize] <string>
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves the supported Azure VM Disk SKUs available for a specific provider and VM size. This information is essential for configuring storage options when creating new pools and managing virtual machine deployments. Use this cmdlet to validate supported disk configurations before deploying virtual machines in your next-gen environment.

## EXAMPLES

### EXAMPLE 1

# Retrieves the Disk SKU details for a specific VM SKU
Get-HCSAzureDiskSkus -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId 6450e94c5d90001cd2d3ded -VmSize Standard_A4_v2

## PARAMETERS

### -OrgId

Long OrgId of the organization.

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

### -VmSize

Provide the VMSize to retrieve the supported Disk SKUIdetails.
Example : Standard_D16s_v4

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

