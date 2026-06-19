---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Invoke-HCSAgentDCT
---

# Invoke-HCSAgentDCT

## SYNOPSIS

Initiates DCT log collection for an Agent VM in the Horizon next-gen environment.

## SYNTAX

### __AllParameterSets

```
Invoke-HCSAgentDCT [[-OrgId] <string>] [-PoolId] <string> [-VMId] <string>
 [[-ProviderLabel] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Triggers Agent DCT (Diagnostic Collection Tool) log collection for a specified VM within
a given pool.
Before initiating, validates that the VM exists and is in a PoweredOn state
using Get-HCSPoolVM.
The PoolId maps to the templateId in the API payload.

## EXAMPLES

### EXAMPLE 1

Invoke-HCSAgentDCT -PoolId "677fad250ab0067dc606b5ed" -VMId "HST-Pool-A-002"

### EXAMPLE 2

Invoke-HCSAgentDCT -PoolId "677fad250ab0067dc606b5ed" -VMId "HST-Pool-A-002" -ProviderLabel "azure"

## PARAMETERS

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

Pool ID (Template ID) containing the target VM.
Maps to templateId in the API payload.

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

### -ProviderLabel

Optional.
Provider label (e.g., "azure").
Defaults to empty string.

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

### -VMId

The VM ID/name to collect logs from.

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

