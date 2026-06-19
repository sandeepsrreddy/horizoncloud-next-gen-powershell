---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAzureVmSkus
---

# Get-HCSAzureVmSkus

## SYNOPSIS

Retrieves the Supported Azure VM SKUs details for a specific Provider.

## SYNTAX

### __AllParameterSets

```
Get-HCSAzureVmSkus [[-OrgId] <string>] [-ProviderInstanceId] <string> [[-VmSize] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves the supported Azure VM SKUs available for a specific provider, with optional filtering by VM size. This information is critical for determining which virtual machine types can be deployed in your next-gen environment. Use this cmdlet to validate VM size availability before creating pools or configuring deployments.

## EXAMPLES

### EXAMPLE 1

# Retrieves all the vmSKU's supported in next-gen and also provides the information if a specific SKU not available for pool creation 
Get-HCSAzureVmSkus -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId 6450e940000cd2d3ded

# Retrieves the details for a specific SKU
Get-HCSAzureVmSkus -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId 6450e94c5d91f671cd2d3ded -VmSize Standard_A4_v2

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

Provide the Edge provider id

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

### -VmSize

Provide the VMSize to retrieve the details.
Example : Standard_D16s_v4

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

