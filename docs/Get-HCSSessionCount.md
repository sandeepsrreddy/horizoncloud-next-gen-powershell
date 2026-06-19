---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSSessionCount
---

# Get-HCSSessionCount

## SYNOPSIS

Retrieves the Existing session count details

## SYNTAX

### __AllParameterSets

```
Get-HCSSessionCount [[-orgId] <string>] [[-poolId] <string>] [[-poolGroupId] <string>]
 [[-PoolName] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves session count statistics for your organization, optionally filtered by pool or pool group. This cmdlet provides aggregated session count data for capacity planning and monitoring. Use this to quickly assess session load across your infrastructure.

## EXAMPLES

### EXAMPLE 1

# Retrieves the Session Count details for all the pools
    Get-HCSSessionCount -OrgId f9b98412-658b-45db-a06b-000000000000

# Retrieves the Session Count details for specific pool
    Get-HCSSessionCount -OrgId f9b98412-658b-45db-a06b-000000000000 -poolid 6718c5ee0000003100

## PARAMETERS

### -orgId

Long OrgId of the organization.
retrives the sessions count details for all the pools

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

optional parameter , Provide the poolGroup id to retrive the Connected & Disconnected count for the specific poolGroup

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

### -poolId

optional parameter , Provide the pool id to retrive the Connected & Disconnected count for the specific pool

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

### -PoolName

optional parameter , Provide the poolName to retrive the Connected & Disconnected count for the specific pool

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

