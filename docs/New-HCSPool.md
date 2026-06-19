---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSPool
---

# New-HCSPool

## SYNOPSIS

Creates a New Pool with provided parameters in next-gen Org

## SYNTAX

### JsonInput

```
New-HCSPool [[-JsonFilePath] <string>] [-OrgId <string>] [-PoolName <string>] [-PoolType <string>]
 [-Description <string>] [-ImageId <string>] [-MarkerId <string>] [-AvailabilityZone <bool>]
 [-VmModelSku <string>] [-DiskSku <string>] [-SubnetId <string>] [-ComputerOU <string>]
 [-ActiveDirectoryId <string>] [-uagDeploymentId <string>] [-ProviderInstanceId <string>]
 [-ProvisioningType <string>] [-MinSpareVm <int>] [-MaximumSpareVm <int>] [-MaximumVm <int>]
 [-SessionsPerVm <int>] [-VmNamePrefix <string>] [-DiskSizeInGB <int>] [-ReuseVmId <bool>]
 [-DesktopAdminUsername <string>] [-DesktopAdminPassword <securestring>] [-DiskEncryption <bool>]
 [-DEMId <string>] [-ProxyServer <string>] [-ProxyPort <int>] [-ManualVM <bool>]
 [-Hibernation <bool>] [-TimeZone <string>] [-DayLightDisabled <bool>]
 [-PostCustomizationScriptPath <string>] [-PostCustomizationScriptParam <string>]
 [-PostCustomizationScriptExecutionTimeSecs <int>] [-PostCustomizationFailOnStartupError <bool>]
 [-AzureHybridJoinEnabled <bool>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates a New Pool with provided parameters in next-gen Org    
If a JSON payload exists, there is no need to pass any parameters, as the cmdlet will read the information from the JSON file and create the pool accordingly.
However, if the JSON parameters are not provided, you must pass the following mandatory parameters:
    OrgId,PoolName,PoolType,ImageId,MarkerId,VmModelSku,DiskSku,ActiveDirectoryId,uagDeploymentId,providerId,DesktopAdminUsername,DesktopAdminPassword,ComputerOU

The cmdlet automatically validates that the specified image supports the pool type being created.
MULTI_SESSION pools require images with multi-session OS support.
If a MULTI_SESSION pool is requested with a single-session image, creation will be rejected.

## EXAMPLES

### EXAMPLE 1

# Pool creation by providing JSON file
New-HCSPool -JsonFilePath "C:\temp\new-pool-01.json" -Verbose

### EXAMPLE 2

# Create a floating pool with direct parameters
$adminPassword = ConvertTo-SecureString "PoolAdminPassword!" -AsPlainText -Force
New-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolName "Windows-11-Pool" -PoolType FLOATING -ImageId "699736406808cbba4425ccff" -MarkerId "6978marker001" -VmModelSku "Standard_D4s_v5" -DiskSku "Premium_LRS" -ActiveDirectoryId "6979ad001" -uagDeploymentId "6978uag001" -ProviderInstanceId "6978prov001" -DesktopAdminUsername "pooladmin" -DesktopAdminPassword $adminPassword -ComputerOU "OU=Pools,DC=company,DC=com" -Verbose

# Pool Creation with Mandatory parameters

    New-HCSPool -PoolName "P01-Shell-Pool" -PoolType FLOATING -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_F2s -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -Verbose

# Pool Creation with proxy

    New-HCSPool -PoolName "P02-Shell-Pool" -PoolType FLOATING -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_F2s -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -ProxyServer "10.0.0.4" -ProxyPort 3128 -Verbose

# Pool creation with provision type as OnDemand , SpareVMs,specific Subnet & sessionperVM for a MultiSession Pool

    New-HCSPool -PoolName "P03-Shell-Pool" -PoolType FLOATING -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_F2s -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -SubnetId "/subscriptions/xxxxe-2xx2-xxx-8xxx-xx61xxxxf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01/subnets/VM_02" -ProvisioningType ON_DEMAND -MinSpareVm 2 -MaximumSpareVm 3 -MaximumVm 10 -SessionsPerVm 7 -Verbose

# Pool creation for DEDICATED pool with hibernation enabled

    New-HCSPool -PoolName "P04-Dedicated-Hibernation" -PoolType DEDICATED -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_D2as_v5 -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -Hibernation $true -TimeZone "America/New_York" -AzureHybridJoinEnabled $true -Verbose

## PARAMETERS

### -ActiveDirectoryId

Provide the ActiveDirectoryId
Get-HCSAD cmdlet will be useful to get this information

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

### -AvailabilityZone

The Boolean value defaults to $false.
Set it to $true to enable the AvailabilityZone.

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

### -AzureHybridJoinEnabled

Boolean to enable Azure Hybrid Join.
Default is $false.
Set to $true to join VMs to Azure AD seamlessly.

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

### -ComputerOU

Provide the computerOU where the VM's will join the domain - Ex: "OU=Computers,OU=Horizon,DC=domain,DC=com"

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

### -DayLightDisabled

Boolean to disable daylight saving time.
Default is $false.

```yaml
Type: System.Boolean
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Description

It's an optional parameter .
provide a description for the pool if necessary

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

### -DesktopAdminPassword

Image Vm administrator password
since the parameter is a securestring - convert the password to securestring and pass as a variable
Example:
    $password="P@s$W0rd123#" | ConvertTo-SecureString -AsPlainText -Force

    To check the above converted password is correct then execute -> ConvertFrom-SecureString $password -AsPlainText

```yaml
Type: System.Security.SecureString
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

### -DesktopAdminUsername

Image Vm administrator user name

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

### -DiskEncryption

The Boolean value defaults to $false.
Set it to $true to enable the DiskEncryption.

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

### -DiskSizeInGB

{{ Fill DiskSizeInGB Description }}

```yaml
Type: System.Int32
DefaultValue: 127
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

### -DiskSku

Provide the DiskSku - allowed values are 'Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'Standard_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'UltraSSD_LRS'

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

### -Hibernation

Boolean parameter to enable hibernation for DEDICATED pools.
Default is $false.
When set to $true, enables VM hibernation capability for eligible VM sizes.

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

### -ManualVM

{{ Fill ManualVM Description }}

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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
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
DefaultValue: 1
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

### -MaximumVm

Maximum number of VM's can be provisioned in the pool
Default value is set to 1 and can be modified after pool creation

```yaml
Type: System.Int32
DefaultValue: 1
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

### -MinSpareVm

Minimum number of spare/unassigned VM's to be always available in a pool
Default value is set to 1 and can be modified after pool creation

```yaml
Type: System.Int32
DefaultValue: 1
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

### -PoolName

Name of the pool.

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

### -PoolType

Provide the poolType - allowed values are 'FLOATING', 'DEDICATED', 'MULTI_SESSION'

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

### -PostCustomizationFailOnStartupError

Boolean to fail startup if post-customization script fails.
Default is $false.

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

### -PostCustomizationScriptExecutionTimeSecs

Timeout in seconds for the post-customization script execution.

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

### -PostCustomizationScriptParam

Parameters to pass to the post-customization script.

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

### -PostCustomizationScriptPath

Path to a custom post-customization script to run after VM provisioning.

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
  Position: Named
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ReuseVmId

The Boolean value defaults to $true.
Set it to $false if new vmName needed

```yaml
Type: System.Boolean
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

### -SessionsPerVm

Default to 1 and configurable 
How many sessions can be possible in a VM , For Muiltisession Pools this parameter can be configurable and if not provided for any reason this input is editable from the pool
For Dedicated & Floating pools this values shoubde set to 1

```yaml
Type: System.Int32
DefaultValue: 5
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -TimeZone

TimeZone for the template.
Default is 'Asia/Kolkata'.
Example: 'America/New_York', 'Europe/London', etc.

```yaml
Type: System.String
DefaultValue: US/Eastern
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

### -uagDeploymentId

Provide the UagDeploymentId
Get-HCSUAG cmdlet will be useful to get this information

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

### -VmModelSku

Provide the VmModel - Ex: Standard_A4_v2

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

### -VmNamePrefix

Provide the VMNamePattern , if not provided then from the poolName the cmdlet autogenerates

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

Image Validation:
The cmdlet automatically validates image compatibility with the specified PoolType:
- MULTI_SESSION pools require images with supportsMultiSession = $true
- DEDICATED and FLOATING pools support all image types
If image validation fails, pool creation will be rejected with a detailed error message.

If image details cannot be retrieved, creation will proceed with a warning to allow fallback scenarios.


## RELATED LINKS

{{ Fill in the related links here }}

