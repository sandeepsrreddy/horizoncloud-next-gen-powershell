---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSProvider
---

# Get-HCSProvider

## SYNOPSIS

Gets the Horizon next-gen provider details

## SYNTAX

### orgId (Default)

```
Get-HCSProvider [[-orgId] <string>] [[-reportedStatus] <string>] [[-ProviderInstanceId] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves all providers (hypervisors and cloud platforms) configured in your next-gen organization. Providers supply the infrastructure resources needed to provision and deliver desktops and applications. The optional reportedStatus parameter includes health and connectivity information for each provider instance.

## EXAMPLES

### EXAMPLE 1

# Get all providers for the organization
Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

# Get all providers with health status details
Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ReportedStatus $true

### EXAMPLE 3

# Get specific provider details by ProviderInstanceId
Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId 66eacc4e2e61330d52254409

### EXAMPLE 4

# Get each provider health details
Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ReportedStatus $true | `
    Select Name,Id,@{N="Status";E={if($_.healthStatusDetails){$_.healthStatusDetails.providerInstanceHealthStatus}else{"NotInUse"}}}

### EXAMPLE 5

# Get subscription, application ID and region details
Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 | `
    Select Name,Id, `
        @{N="SubscriptionId";E={$_.providerDetails.data.subscriptionId}}, `
        @{N="DirectoryId";E={$_.providerDetails.data.directoryId}}, `
        @{N="ApplicationId";E={$_.providerDetails.data.applicationId}}, `
        @{N="Region";E={$_.providerDetails.data.region}} | ft -AutoSize

### EXAMPLE 6

# Get health and datacenter details
Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ReportedStatus $true | `
    Select Name,Id, `
        @{N="Status";E={if($_.healthStatusDetails){$_.healthStatusDetails.providerInstanceHealthStatus}else{"NotInUse"}}}, `
        @{N="HDC Name";E={$_.hdc.name}}, `
        @{N="HDC Url";E={$_.hdc.url}}, `
        @{N="HDC vmHub Url";E={$_.hdc.vmHubURL}}, `
        @{N="HDC vmHub Name";E={$_.hdc.vmHub.name}} | ft -AutoSize

## PARAMETERS

### -orgId

Long organization ID.
If omitted the value is derived from the current access token.
Every organization in the next-gen has a long OrgId and a short OrgId.
Kindly copy the long OrgId 
and input it into this parameter.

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

Optional.
Provide the ProviderInstanceId to get specific provider details instead of listing all providers.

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

### -reportedStatus

When set to $true, retrieves the current health status details of the provider.

Accepts a boolean value of $true or $false.
Default: $false.

```yaml
Type: System.String
DefaultValue: ''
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

