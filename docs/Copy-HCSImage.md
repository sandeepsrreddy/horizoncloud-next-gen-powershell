---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Copy-HCSImage
---

# Copy-HCSImage

## SYNOPSIS

Create a New Image copy

## SYNTAX

### __AllParameterSets

```
Copy-HCSImage [[-OrgId] <string>] [[-ImageId] <string>] [[-VersionId] <string>] [[-VnetId] <string>]
 [[-SubnetId] <string>] [[-InputObject] <Object>] [[-CopyType] <string>] [[-ImageName] <string>]
 [[-PublicIp] <string>] [[-Description] <string>] [[-VersionType] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Copy-HCSImage cmdlet creates a new copy of an image or specific image version for deployment in next-gen environments. This operation supports cloning both entire images and specific versions, allowing you to maintain multiple copies across different networks. The copied image can be deployed to specified subnets with custom naming and descriptions.

## EXAMPLES

### EXAMPLE 1

# Clone from a specific image version
Copy-HCSImage -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 660ab3000000ed06c06c -VersionId 660ab000005ed06cf0d -CopyType Version -VnetId "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01" -SubnetId "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01/subnets/VM_01" -ImageName "ClonedImage-v2"

### EXAMPLE 2

# Clone an entire image by name for use across multiple pools
Copy-HCSImage -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageName "W10-Image-01" -VersionId 660ab000005ed06cf0d -CopyType Image -Description "Production clone - Windows 10" -VnetId "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01" -SubnetId "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01/subnets/VM_01"

## PARAMETERS

### -CopyType

{{ Fill CopyType Description }}

```yaml
Type: System.String
DefaultValue: ImageVersion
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

### -Description

Please specify the description of the image copy - it's an optional parameter

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 9
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ImageId

Please provide the ImageId of the image needs to copied / cloned

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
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

### -ImageName

Please specify the ImageName form where you would like to initiate the copy - it's an optional parameter if the clone parameter is mentioned as version

```yaml
Type: System.String
DefaultValue: ''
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

### -InputObject

{{ Fill InputObject Description }}

```yaml
Type: System.Object
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 5
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: true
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
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PublicIp

By default PublicIp is set to false and it's an optional parameter, by adding this parameter as true the new image vm gets the publicIp assigned

```yaml
Type: System.String
DefaultValue: false
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 8
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SubnetId

Provide the Subnet complete path

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- Subnet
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

Please provide the VersionId of the image version needs to copied / cloned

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VersionType

Please specify the VersionType - allowed values are Major or Major
By default the versionType set as True if not specified

```yaml
Type: System.String
DefaultValue: Major
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 10
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VnetId

Provide the vNet complete path

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- VNet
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

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable,
-InformationAction, -InformationVariable, -OutBuffer, -OutVariable, -PipelineVariable,
-ProgressAction, -Verbose, -WarningAction, and -WarningVariable. For more information, see
[about_CommonParameters](https://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.String

{{ Fill in the Description }}

### System.Object

{{ Fill in the Description }}

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

