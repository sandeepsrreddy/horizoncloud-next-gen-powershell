---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSApplication
---

# Get-HCSApplication

## SYNOPSIS

Retrieves application details from the app catalog for one or more pools.

## SYNTAX

### __AllParameterSets

```
Get-HCSApplication [[-OrgId] <string>] [-PoolId] <string[]> [-Detailed] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves application details from the app catalog for specified pools in your Horizon next-gen environment. By default, the cmdlet returns a flattened summary of key application fields for quick reference. Use the -Detailed parameter to get complete raw API response objects when full nested property details are needed.

## EXAMPLES

### EXAMPLE 1

Get-HCSApplication -PoolId "69a0fcf7601728eab36c0c79"

### EXAMPLE 2

Get-HCSApplication -PoolId "69a0fcf7601728eab36c0c79" -Detailed

### EXAMPLE 3

Get-HCSApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79"

### EXAMPLE 4

Get-HCSApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId @("69a0fcf7601728eab36c0c79", "anotherPoolId")

### EXAMPLE 5

Get-HCSApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79" | Format-Table -AutoSize

## PARAMETERS

### -Detailed

When specified, returns the complete raw API response objects including all nested properties
such as application icons, all pool details entries, and any additional metadata.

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

### -OrgId

The long OrgId of the organization.
If omitted, the value is derived from the current access token.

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

### -PoolId

One or more Pool IDs to query applications for.
Accepts an array of pool ID strings.

```yaml
Type: System.String[]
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

