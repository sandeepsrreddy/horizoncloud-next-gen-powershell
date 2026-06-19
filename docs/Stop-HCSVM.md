---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Stop-HCSVM
---

# Stop-HCSVM

## SYNOPSIS

Shutdown or power off one or more VMs in a pool.

## SYNTAX

### __AllParameterSets

```
Stop-HCSVM [[-OrgId] <string>] [-PoolId] <string> [-VMId] <string[]> [-Force] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

By default, sends a graceful shutdown (OS-level) request for one or more VMs within the specified pool.
Use -Force to send a hard power-off instead (equivalent to pulling the power cable — no OS shutdown).

Action mapping:
  Default (-Force not set) → action=shutdown   (graceful OS shutdown)
  -Force                   → action=powerOff   (hard power off, immediate)

The API issues the action asynchronously and returns HTTP 202 on success.
All VMs must belong to the same pool/template, and must be in PoweredOn state.

## EXAMPLES

### EXAMPLE 1

# Graceful OS shutdown (default)
Stop-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "sso-proxy-000"

### EXAMPLE 2

# Hard power-off
Stop-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "sso-proxy-000" -Force

### EXAMPLE 3

# Graceful shutdown of multiple VMs
Stop-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "vm-001","vm-002","vm-003"

## PARAMETERS

### -Force

When specified, issues a hard power-off (powerOff) instead of a graceful shutdown.
Use when the VM is unresponsive or when an immediate stop is required.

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

Long OrgId of the organization.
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

The pool (template) ID that the VMs belong to.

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

### -VMId

One or more VM names/IDs to stop.
Accepts an array: -VMId "vm1","vm2"

```yaml
Type: System.String[]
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

