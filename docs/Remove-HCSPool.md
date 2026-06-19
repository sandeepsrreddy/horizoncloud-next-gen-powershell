---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Remove-HCSPool
---

# Remove-HCSPool

## SYNOPSIS

Deletes a Pool

## SYNTAX

### __AllParameterSets

```
Remove-HCSPool [-orgId] <string> [[-PoolName] <string>] [-PoolId] <string> [[-force] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Deletes a specific pool from your next-gen organization. When the Force parameter is set to $true, all warning messages are disregarded, allowing for forced deletion of the pool. You can identify the pool to remove using its name or ID.

## EXAMPLES

### EXAMPLE 1

Remove-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolName NextgenPool1

### EXAMPLE 2

Remove-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 666axxxxxxxx

### EXAMPLE 3

Remove-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolName NextgenPool1 -force $true

### EXAMPLE 4

Remove-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 666axxxxxxxx -force $true

### EXAMPLE 5

Remove-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 666axxxxxxxx -force $false

## PARAMETERS

### -force

parameter accepts a boolean value of $true or $false as input.
When set to $true, all warning messages are disregarded, allowing for the forced deletion of the Pool
By default the force is false

```yaml
Type: System.String
DefaultValue: False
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
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolId

{{ Fill PoolId Description }}

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 2
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolName

Please provide the Pool Name for a specific pool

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

