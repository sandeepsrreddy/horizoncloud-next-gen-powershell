---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSApplicationScanStatus
---

# Get-HCSApplicationScanStatus

## SYNOPSIS

Gets the application scan status for one or more pools.

## SYNTAX

### __AllParameterSets

```
Get-HCSApplicationScanStatus [[-OrgId] <string>] [-PoolId] <string[]>
 [[-IncludeLastScanTime] <bool>] [-Detailed] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves the current application scan status for specified pools in the Omnissa Horizon app-management service. This cmdlet provides visibility into scan operations, validity periods, and any scan failures across your application catalog. By default, returns a flattened summary; use -Detailed to access the complete raw API response with all diagnostic information.

## EXAMPLES

### EXAMPLE 1

Get-HCSApplicationScanStatus -PoolId "69a0fcf7601728eab36c0c79"

### EXAMPLE 2

Get-HCSApplicationScanStatus -PoolId "69a0fcf7601728eab36c0c79" -Detailed

### EXAMPLE 3

Get-HCSApplicationScanStatus -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79"

### EXAMPLE 4

Get-HCSApplicationScanStatus -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId @("69a0fcf7601728eab36c0c79", "anotherPoolId")

## PARAMETERS

### -Detailed

When specified, returns the full raw API response including location, scanValidityDays,
failedPoolsForIcons, lastScannedTime and complete error details per pool.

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

### -IncludeLastScanTime

When set to $true, includes the last scan time in the response.
Default: $true.

```yaml
Type: System.Boolean
DefaultValue: True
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

One or more Pool IDs to retrieve scan status for.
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

