---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSEdge
---

# New-HCSEdge

## SYNOPSIS

Creates a New Edge with provided parameters in next-gen Org

## SYNTAX

### JsonInput

```
New-HCSEdge [[-JsonFilePath] <string>] [-EdgeName <string>] [-Description <string>]
 [-EdgeType <string>] [-ProviderId <string>] [-Subnet <psobject>] [-UserAssignedIdentity <string>]
 [-EdgeOutboundType <string>] [-OrgId <string>] [-podCIDR <string>] [-serviceCIDR <string>]
 [-resourceTags <string[]>] [-enablePrivateEndpoint <string>] [-proxyName <string>]
 [-proxyHost <string>] [-proxyPort <int>] [-proxyType <string>] [-proxyUsername <string>]
 [-proxyPassword <string>] [-proxySSLEnabled <bool>] [-proxyCertificate <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates a New Edge with provided parameters in next-gen Org   
If a JSON payload exists, there is no need to pass any parameters, as the cmdlet will read the information from the JSON file and create the pool accordingly.
However, if the JSON parameters are not provided, you must pass the following mandatory parameters:
    OrgId,EdgeName,PoolGroupType,EdgeType,ProviderId,Subnet,UserAssignedIdentity,EdgeOutboundType,LogoffDisconnectedSessions,podCIDR,serviceCIDR

## EXAMPLES

### EXAMPLE 1

# - For AKS: require OrgId, EdgeName, EdgeType, ProviderId, Subnet, UserAssignedIdentity, EdgeOutboundType, podCIDR, serviceCIDR
# - For VM : require OrgId, EdgeName, EdgeType, ProviderId, Subnet (EdgeOutboundType and UserAssignedIdentity are NOT required)
# Edge creation by providing JSON file

New-HCSEdge -JsonFilePath "C:/temp/new-edge-01.json" -Verbose

# Edge Creation - AKS EdgeType

    New-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -EdgeName "Power-Edge-01" -EdgeType AKS -ProviderId 63200xxxxxxxxbf65xx -Subnet $subnet -UserAssignedIdentity "/subscriptions/2xxx5-3xx-4axx-9xx7-2xxxxxfb3/resourcegroups/HCS_DEVOPS_RG_1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/hcsdevops-03-aks-identity" -EdgeOutboundType NAT_GATEWAY -podCIDR "10.251.8.0/21" -serviceCIDR "10.251.0.0/27" -Verbose

# Edge Creation - VM EdgeType

    New-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -EdgeName "Horizon-Edge-WestUS2" -EdgeType VM -ProviderId 697eff5dd5c0216ae7b0eedd -Subnet $subnet -Verbose

## PARAMETERS

### -Description

{{ Fill Description Description }}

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

### -EdgeName

Name of the Edge.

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

### -EdgeOutboundType

provide EdgeOutboundType - allowed values are NAT_GATEWAY , USER_DEFINED_ROUTES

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

### -EdgeType

Provide the EdgeType - allowed values are 'AKS', 'VM'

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

### -enablePrivateEndpoint

PrivateLink support for VDI's to Horizon control plane connectivity - default enabled

```yaml
Type: System.String
DefaultValue: True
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

### -JsonFilePath

Provide the path to JSON file

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: JsonInput
  Position: 0
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -podCIDR

Provide the podCIDR
provide the CIDR range with minimum /21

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

### -ProviderId

Provide the ProviderId, Get-HCSProvider can help getting this information
Example: 
Get-HCSProvider | select Name,@{N="ProviderId";E={$_.id}},@{N="SubscriptionId";E={$_.providerDetails.data.subscriptionId}},@{N="DirectoryId";E={$_.providerDetails.data.directoryId}},@{N="ApplicationId";E={$_.providerDetails.data.applicationId}},@{N="Azure Region";E={$_.providerDetails.data.region}} | ft -AutoSize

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

### -proxyCertificate

Optional paramter - Provide proxyCertificate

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

### -proxyHost

Optional paramter - Provide the proxy server IP or FQDN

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

### -proxyName

Optional paramter - Provide proxyName .
this name will be used to identify the proxy configuration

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

### -proxyPassword

Optional paramter - Provide proxyPassword.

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

### -proxyPort

optional paramter - Provide proxyPort

```yaml
Type: System.Int32
DefaultValue: 0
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

### -proxySSLEnabled

Optional paramter - Provide proxySSLEnabled

```yaml
Type: System.Boolean
DefaultValue: False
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

### -proxyType

{{ Fill proxyType Description }}

```yaml
Type: System.String
DefaultValue: HTTP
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

### -proxyUsername

optional paramter - Provide proxyUsername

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

### -resourceTags

Provide the resourceTags for resource groups , this parameter accept multiple  values and specify them as comma separated

```yaml
Type: System.String[]
DefaultValue: '@()'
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

### -serviceCIDR

Provide the serviceCIDR
provide the CIDR range with minimum /27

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

### -Subnet

Provide the Management subnet details for deploying edge
Example : 
1 - Get vNet Details - copy the id
    Get-HCSNetworks -ProviderInstanceId 672a1e709c27cc5be95a7061 -OrgId f9b98412-658b-45db-a06b-000000000000 
2 - by using id (vNetId) fetch the subnet details where we wouldlike to deploy the edge
$subnet01=Get-HCSSubnets -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderId 6450e94c5dxxxxxx3ded -Environment azure -VnetId "/subscriptions/axxxx-2xx2-4xx3-xxfc-8xxxxxdxx/resourceGroups/HCS_DEV_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEV_VNET_01" | ? {$_.id -match  "Management"}
3 - if there are more subnets with the name of Management then pick one in random
$randomManagementSubnet = $subnet01[(Get-Random -Maximum ([array]$subnet01).count)]

```yaml
Type: System.Management.Automation.PSObject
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

### -UserAssignedIdentity

Provide UserAssignedIdentity complete ID
Example:
Get-HCSUserAssignedIdentities -ProviderId 6450xxxxxxxxd -OrgId f9b98412-658b-45db-a06b-000000000000 
Copy the complete ID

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

