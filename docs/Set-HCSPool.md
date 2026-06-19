---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSPool
---

# Set-HCSPool

## SYNOPSIS

patch the pool with provided properties

## SYNTAX

### __AllParameterSets

```
Set-HCSPool [-OrgId] <string> [-PoolId] <string> [[-PoolType] <string>] [[-SessionsPerVm] <string>]
 [[-ProxyServer] <string>] [[-ProxyPort] <int>] [[-Description] <string>] [[-ImageId] <string>]
 [[-MarkerId] <string>] [[-ProvisioningType] <string>] [[-DiskSku] <string>]
 [[-VmModelSku] <string>] [[-SubnetId] <string>] [[-DiskEncryption] <Object>]
 [[-AvailabilityZone] <Object>] [[-DEMId] <string>] [[-MinSpareVm] <int>] [[-MaximumSpareVm] <int>]
 [[-MaximumVm] <int>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Updates pool configuration properties such as session count, VM parameters, resource tagging, and provisioning settings. This cmdlet supports modifying capacity policies, image/marker references, VM SKUs, networking, and encryption settings. Changes can be applied directly or via pipeline input from Get-HCSPool.

## EXAMPLES

### EXAMPLE 1

# Update SessionsPerVM
    set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b -PoolType MULTI_SESSION -SessionsPerVm 10
# Update Description
    Set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b  -Description "updated using powershell"
# Update VMSku & DiskSku
    Set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b -PoolType MULTI_SESSION -VmModelSku "Standard_F2s_v2" -DiskSku StandardSSD_LRS
# Update Spare policy
    set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b -PoolType MULTI_SESSION -MinSpareVm 1 -MaximumVm 3 -MaximumSpareVm 2 -ProvisioningType ON_DEMAND
# using in pipeline , pools piped from Get-HCSPool will automatically bind PoolId and OrgId
    Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 666a66a9fa7cdf1fbf6618be | Set-HCSPool -MaximumVm 4 -ProvisioningType ON_DEMAND -MinSpareVm 1 -MaximumSpareVm 2

## PARAMETERS

### -AvailabilityZone

The Boolean value defaults to $false.
Set it to $true to enable the AvailabilityZone.

```yaml
Type: System.Object
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 14
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -DEMId

if DEM is configured , provide the DEM ID
if the DEM ID is passwed ,DEM uses NOAD mode hence if DEM is delivered through group polices then don't specify this parameter

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 15
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Description

Pool description

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 6
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -DiskEncryption

The Boolean value defaults to $false.
Set it to $true to enable the DiskEncryption.

```yaml
Type: System.Object
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 13
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -DiskSku

Provide the DiskSku - allowed values are 'Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'Standard_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'UltraSSD_LRS'

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 10
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ImageId

provide the mageId from which pool VMs needs to be created .
Get-HCSImage will help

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -MarkerId

provide the MarkerId of the ImageId from which pool VMs needs to be created .
Get-HCSImage will help

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 8
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -MaximumSpareVm

Maximum number of spare/unassigned VM's can be possible in a pool
Default value is set to 1 and can be modified after pool creation

```yaml
Type: System.Int32
DefaultValue: 0
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 17
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -MaximumVm

Maximum number of VM's can be provisioned in the pool
Default value is set to 1 and can be modified after pool creation

```yaml
Type: System.Int32
DefaultValue: 0
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 18
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -MinSpareVm

Minimum number of spare/unassigned VM's to be always available in a pool
Default value is set to 1 and can be modified after pool creation

```yaml
Type: System.Int32
DefaultValue: 0
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 16
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OrgId

The long OrgId for the organization.
Please copy and input the OrgId into this parameter.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolId

poolId of the pool -  Get-HCSPool will help

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- id
ParameterSets:
- Name: (All)
  Position: 1
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolType

Provide the poolType - allowed values are 'FLOATING', 'DEDICATED', 'MULTI_SESSION'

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

### -ProvisioningType

Provide the ProvisioningType - allowed values are 'ON_DEMAND', 'UP_FRONT'

```yaml
Type: System.String
DefaultValue: UP_FRONT
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 9
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProxyPort

proxy servver port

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ProxyServer

proxy server IP / Hostname for agent to Horizon Cloud ControlPlane communication

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 4
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SessionsPerVm

How many sessions can be possible in a VM , For Muiltisession Pools this parameter can be configurable
For Dedicated & Floating pools this values shoubde set to 1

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SubnetId

Provide the SubnetId Ex: "/subscriptions/xxx-34a2-4a23-x9f7-254xxxfb3/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_CENTRAL_VNET_01/subnets/VDI01"
(Get-HCSNetworks -OrgId $OrgId -ProviderId $ProviderId -Environment Azure -Preffered $true).desktop can help in getting the information
if the SubnetId not provided then cmdlet take the preffered networks on the provider as input

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 12
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VmModelSku

Provide the VmModel - Ex: Standard_A4_v2

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 11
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

### System.Int32

{{ Fill in the Description }}

### System.Object

{{ Fill in the Description }}

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

