---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSGroupUsers
---

# Get-HCSGroupUsers

## SYNOPSIS

Retrieves the users who are part of a specific group synced to the Identity provider.

## SYNTAX

### __AllParameterSets

```
Get-HCSGroupUsers [[-ProviderInstanceId] <string>] [-groupId] <string> [[-transitive] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves the users who are members of a specific group synchronized with your identity provider. Optionally expand the result to include transitive group members by setting the transitive parameter to $true. This cmdlet is useful for auditing group membership and understanding user access to infrastructure resources.

## EXAMPLES

### EXAMPLE 1

Get-HCSGroupUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -groupIdId 691c3dx8-7c9c-442e-b282-be117v71646

### EXAMPLE 2

Get-HCSGroupUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -groupIdId 691c3dx8-7c9c-442e-b282-be117v71646 -transitive $true

### EXAMPLE 3

Get-HCSGroupUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -groupIdId 691c3dx8-7c9c-442e-b282-be117v71646 -transitive $false

## PARAMETERS

### -groupId

Please provide the groupId, which can be retrieved from Get-HCSGroups.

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
  Position: 0
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -transitive

{{ Fill transitive Description }}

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

