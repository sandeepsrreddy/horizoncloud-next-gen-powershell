---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSEntitlement
---

# New-HCSEntitlement

## SYNOPSIS

Creates new entitlments.

## SYNTAX

### __AllParameterSets

```
New-HCSEntitlement [[-OrgId] <string>] [-poolGroupId] <string> [[-userId] <string>]
 [[-groupId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates new entitlements for pool groups, associating users or groups with resources. Entitlements grant access to desktops, applications, and AppVolume resources within your next-gen infrastructure. You can create entitlements for individual users, user groups, or both simultaneously.

## EXAMPLES

### EXAMPLE 1

# Create new  eititlements 
    New-HCSEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -userId 680xxx-42xxb-4xxc-bxx0a-3xfbxxxx3xb5
    
    New-HCSEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -groupId 002x1xxa-c5x9-4x12-xxx-fxxxx8xxdxx4

New-HCSEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -userId 680xxx-42xxb-4xxc-bxx0a-3xfbxxxx3xb5 -groupId 002x1xxa-c5x9-4x12-xxx-fxxxx8xxdxx4

## PARAMETERS

### -groupId

Enter the groupId to add the enitlement
groupId can be found using "Get-HCSGroups -orgId f9b98412-658b-45db-a06b-000000000000"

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

### -OrgId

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

Provide the poolGroup id.
PoolGroupId can be found using "Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000| select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}}"

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 1
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -userId

Enter the userId to add the enitlement
userId can be found using "Get-HCSUsers -orgId f9b98412-658b-45db-a06b-000000000000 -userName user01"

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

