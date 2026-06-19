---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAgentDCT
---

# Get-HCSAgentDCT

## SYNOPSIS

Retrieves Agent DCT log collection statuses from the Horizon next-gen environment.

## SYNTAX

### __AllParameterSets

```
Get-HCSAgentDCT [[-OrgId] <string>] [[-VmId] <string>] [[-PoolId] <string>] [[-Size] <int>]
 [-DCTLog] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Fetches the DCT (Diagnostic Collection Tool) log collection status for Agent components in your Horizon environment. This cmdlet provides visibility into diagnostic logs collected from agents with support for pagination and filtering by specific VM or Pool identifiers. Use this to monitor diagnostic collection operations and access available log bundles for troubleshooting.

## EXAMPLES

### EXAMPLE 1

Get-HCSAgentDCT

### EXAMPLE 2

Get-HCSAgentDCT -VmId "HST-Pool-A-001"

### EXAMPLE 3

Get-HCSAgentDCT -PoolId "677fad250ab0067dc606b5ed"

### EXAMPLE 4

Get-HCSAgentDCT -DCTLog

### EXAMPLE 5

Get-HCSAgentDCT -DCTLog | Format-Table -AutoSize

### EXAMPLE 6

Get-HCSAgentDCT | Where-Object { $_.statusAbbr -eq "ERROR" } | Select-Object vmId, errorMessage | Format-Table -AutoSize

## PARAMETERS

### -DCTLog

When specified, returns a summary view of only the entries that have a DCT log bundle available,
showing vmId, createTimestamp, expiryTimestamp, readAccessUri, and initiator.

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

Organization ID.
If omitted, derived from the current access token.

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

Optional.
Filter results to a specific Pool (Template) ID.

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

### -Size

Number of results per page.
Default is 100.

```yaml
Type: System.Int32
DefaultValue: 100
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

### -VmId

Optional.
Filter results to a specific VM ID.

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

