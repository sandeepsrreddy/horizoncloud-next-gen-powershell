---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSEntitlements
---

# Get-HCSEntitlements

## SYNOPSIS

Retrieves the per PoolGroup entitlments.

## SYNTAX

### __AllParameterSets

```
Get-HCSEntitlements [[-orgId] <string>] [-poolGroupId] <string> [[-appIdentifier] <string>]
 [[-appGroupId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves per-PoolGroup entitlements for desktop and application deployments. Both OrgId and PoolGroupId parameters are mandatory to retrieve entitlement information. Optional appIdentifier and appGroupId parameters allow filtering to specific applications or app groups within the pool group.

## EXAMPLES

### EXAMPLE 1

# Retrieves the eititlements 
    Get-HCSEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd

Get-HCSEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd | Select entitlementId,entitlementType,Name,Id,DomainName,TotalDesktops,TotalApplications | ft -AutoSize

## PARAMETERS

### -appGroupId

{{ Fill appGroupId Description }}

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
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -appIdentifier

It's am optional parameter , used to find published apps on demand with app volumes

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

### -poolGroupId

Provide the poolGroup id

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

## RELATED LINKS

{{ Fill in the related links here }}

