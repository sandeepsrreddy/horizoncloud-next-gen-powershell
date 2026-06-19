---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Invoke-HCSApplicationScan
---

# Invoke-HCSApplicationScan

## SYNOPSIS

Triggers an application scan for one or more pools.

## SYNTAX

### __AllParameterSets

```
Invoke-HCSApplicationScan [[-OrgId] <string>] [-PoolId] <string[]> [[-Rescan] <bool>]
 [[-Retry] <bool>] [-Detailed] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Invoke-HCSApplicationScan cmdlet triggers an application scan on the specified pool(s) 
in the Omnissa Horizon app-management service.
This discovers newly installed or removed 
applications on the pool agents and updates the app catalog accordingly.

## EXAMPLES

### EXAMPLE 1

Invoke-HCSApplicationScan -PoolId "69a0fcf7601728eab36c0c79"

### EXAMPLE 2

Invoke-HCSApplicationScan -PoolId "69a0fcf7601728eab36c0c79" -Detailed

### EXAMPLE 3

Invoke-HCSApplicationScan -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79"

### EXAMPLE 4

Invoke-HCSApplicationScan -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId @("69a0fcf7601728eab36c0c79", "anotherPoolId") -Rescan

### EXAMPLE 5

Invoke-HCSApplicationScan -PoolId "69a0fcf7601728eab36c0c79" -Retry

## PARAMETERS

### -Detailed

When specified, returns the full raw API response including orgId, location, rescanForPools,
and complete error details per pool.
Default returns a flat summary of key fields.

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

One or more Pool IDs to scan.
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

### -Rescan

When specified, forces a full rescan even if a previous scan result exists.
Default: $false.

```yaml
Type: System.Boolean
DefaultValue: False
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

### -Retry

When specified, retries a previously failed scan.
Default: $false.

```yaml
Type: System.Boolean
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

