---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSSession
---

# Get-HCSSession

## SYNOPSIS

Retrieves the Existing sessions details

## SYNTAX

### __AllParameterSets

```
Get-HCSSession [[-OrgId] <string>] [[-poolId] <string>] [[-poolGroupId] <string>]
 [[-PoolName] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves active session details for your organization, optionally filtered by pool or pool group. The output includes virtual machine name, user information, pool details, login time, and session state. This cmdlet helps monitor active user sessions and connection statuses.

## EXAMPLES

### EXAMPLE 1

# Retrieves the Session  details for all the pools
    Get-HCSSession -OrgId f9b98412-658b-45db-a06b-000000000000

# Retrieves the Session  details for specific pool
    Get-HCSSession -OrgId f9b98412-658b-45db-a06b-000000000000 -poolid 6718c5ee0000003100

# Retrieves the Basic Session  details
    Get-HCSSession -orgId f9b98412-658b-45db-a06b-000000000000 | select vmName,userId,username,sessionType,sessionStatus,@{N="SessionStateDuration-Days";E={ New-TimeSpan -Seconds $_.sessionStateDuration}}

    Get-HCSSession -orgId f9b98412-658b-45db-a06b-000000000000 -poolId 6718xxxxxxx0xx | select vmName,userId,username,sessionType,sessionStatus,@{N="SessionStateDuration-Days";E={ New-TimeSpan -Seconds $_.sessionStateDuration}}

    Get-HCSSession -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 6718cxxx7426f5xxxa | select vmName,userId,username,sessionType,sessionStatus,@{N="SessionStateDuration-Days";E={ New-TimeSpan -Seconds $_.sessionStateDuration}}

## PARAMETERS

### -OrgId

Long OrgId of the organization.
retrives the sessions details for all the pools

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

optional parameter , Provide the poolGroup id to retrive session details for the specific poolGroup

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

optional parameter , Provide the pool id to retrive session details for the specific pool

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

optional parameter , Provide the poolName to retrive session details for the specific pool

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

