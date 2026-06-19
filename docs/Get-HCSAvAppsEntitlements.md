---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAvAppsEntitlements
---

# Get-HCSAvAppsEntitlements

## SYNOPSIS

Retrieves entitlements for all AV applications in an organization.

## SYNTAX

### __AllParameterSets

```
Get-HCSAvAppsEntitlements [[-OrgId] <string>] [[-InputObject] <Object>] [[-ApplicationId] <string>]
 [-ResolveNames] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Fetches all AppVolume application entitlements in your organization using efficient bulk API calls. This cmdlet can filter results by ApplicationId or accept piped app objects from Get-HCSAVApps for performance optimization. Optionally resolves entity names to display names using integrated lookups against the HCS user and group databases.

## EXAMPLES

### EXAMPLE 1

Get-HCSAvAppsEntitlements
Get-HCSAvAppsEntitlements -OrgId "1234567890"
Get-HCSAvAppsEntitlements -OrgId "1234567890" -ApplicationId "app-987654321"
Get-HCSAvAppsEntitlements -OrgId "1234567890" -ResolveNames
Get-HCSAVApps -ApplicationId "app-987654321" | Get-HCSAvAppsEntitlements
Get-HCSAVApps | Get-HCSAvAppsEntitlements -ResolveNames

## PARAMETERS

### -ApplicationId

Optional.
Filter results to a specific application by its ID (direct parameter use).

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

### -InputObject

App objects piped from Get-HCSAVApps.
Do not supply this parameter directly.

```yaml
Type: System.Object
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 1
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OrgId

Long OrgId of the organization.
Derived from token if omitted.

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ResolveNames

When specified, attempts to resolve user/group entityId to display names using
Get-HCSUsers and Get-HCSGroups.
Requires those cmdlets to be loaded.
Omit for
faster output using raw entityId as the name.

```yaml
Type: System.Management.Automation.SwitchParameter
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

Requires a valid HCS access token in $env:HCSAccessToken.


## RELATED LINKS

{{ Fill in the related links here }}

