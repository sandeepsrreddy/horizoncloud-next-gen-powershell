---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSPublishedAppsEntitlements
---

# Get-HCSPublishedAppsEntitlements

## SYNOPSIS

Retrieves the per PoolGroup entitlements for published applications.

## SYNTAX

### __AllParameterSets

```
Get-HCSPublishedAppsEntitlements [[-orgId] <string>] [[-poolGroupId] <string>]
 [[-appGroupId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Get-HCSPublishedAppsEntitlements function retrieves entitlement details for published applications within a specified organization and pool group.

It requires an OrgId and optionally accepts a PoolGroupId and AppGroupId to filter the results.
If poolGroupId isn't provided, it retrieves entitlements for all published applications in the organization.

The function checks for a valid access token, retrieves published app details, and then fetches entitlement information for each application, returning a custom object with relevant details.

## EXAMPLES

### EXAMPLE 1

Get-HCSPublishedAppsEntitlements -orgId f9b98412-658b-45db-a06b-000000000000
retrieves all published applications entitlements for the specified organization.

### EXAMPLE 2

Get-HCSPublishedAppsEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd
retrieves all published applications entitlements for the specified organization and pool group.

### EXAMPLE 3

Get-HCSPublishedAppsEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -appGroupId "appGroupIdValue"
retrieves all published applications entitlements for the specified organization, pool group, and application group.

## PARAMETERS

### -appGroupId

The identifier of the application group to filter the published applications.
This parameter is optional.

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

### -orgId

The unique identifier (GUID) of the organization.
This parameter is mandatory.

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

### -poolGroupId

The identifier of the pool group to filter the published applications.
This parameter is optional.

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

Requires a valid HCS access token to be set in the environment variable $env:HCSAccessToken.
Make sure to renew the token if expired using Get-HCSAccessToken before running this function.


## RELATED LINKS

{{ Fill in the related links here }}

