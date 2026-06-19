---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAVEntitlements
---

# Get-HCSAVEntitlements

## SYNOPSIS

Retrieves the AppVolume entitlements.

## SYNTAX

### __AllParameterSets

```
Get-HCSAVEntitlements [[-OrgId] <string>] [[-ApplicationId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves AppVolume entitlements for applications within your organization. The cmdlet requires an OrgId and can optionally filter by ApplicationId; if no ApplicationId is provided, it returns all entitlements for the organization. The cmdlet supports pipeline input from Get-HCSAvApps, automatically using the OrgId and ApplicationId from piped objects.

## EXAMPLES

### EXAMPLE 1

# Get all AppVolume entitlements for the organization
Get-HCSAvApps -OrgId f9b98412-658b-45db-a06b-000000000000 | Get-HCSAVEntitlements

### EXAMPLE 2

# Get entitlements for a specific application
Get-HCSAvApps -OrgId f9b98412-658b-45db-a06b-000000000000 -ApplicationId "6xxxxxxxx" | Get-HCSAVEntitlements

## PARAMETERS

### -ApplicationId

ApplicationId (can be piped from Get-HCSAvApps)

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OrgId

Long OrgId of the organization (can be piped).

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

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable,
-InformationAction, -InformationVariable, -OutBuffer, -OutVariable, -PipelineVariable,
-ProgressAction, -Verbose, -WarningAction, and -WarningVariable. For more information, see
[about_CommonParameters](https://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.String

{{ Fill in the Description }}

## OUTPUTS

## NOTES

When used in a pipeline, the function will automatically include the ApplicationName property in the output response.


## RELATED LINKS

{{ Fill in the related links here }}

