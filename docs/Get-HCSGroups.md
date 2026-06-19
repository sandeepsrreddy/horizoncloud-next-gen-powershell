---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSGroups
---

# Get-HCSGroups

## SYNOPSIS

Retrieves the user information from the associated identity provider (Azure Entra / WorkSpace ONE).

## SYNTAX

### __AllParameterSets

```
Get-HCSGroups [[-orgId] <string>] [[-groupName] <string>] [[-groupId] <string>]
 [[-onPremSid] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves group information from the associated identity provider, such as Azure Entra or WorkSpace ONE. When executed with just the OrgId, it returns all groups synchronized to the identity provider. Optional parameters allow filtering by group name, group ID, or on-premises SID for targeted lookups.

## EXAMPLES

### EXAMPLE 1

Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000 -groupName John

Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000 -groupId John

### EXAMPLE 3

Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000 -onPremSid axx59xxxx2-2xx6d-4cxx-a095-18xxxxrb0fb4

## PARAMETERS

### -groupId

It's an optional parmeter , please provide groupId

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

### -groupName

It's an optional parmeter , Please provide groupName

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

### -onPremSid

It's an optional parmeter , please provide onPremSid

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

### -orgId

Every organization in the next-gen has a long OrgId and a short OrgId.
Kindly copy the long OrgId and input it into this parameter.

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

