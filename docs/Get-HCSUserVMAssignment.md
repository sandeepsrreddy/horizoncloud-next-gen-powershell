---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSUserVMAssignment
---

# Get-HCSUserVMAssignment

## SYNOPSIS

Retrieves VM assignments for a specific user.

## SYNTAX

### __AllParameterSets

```
Get-HCSUserVMAssignment [-UserId] <string> [[-OrgId] <string>] [-ExternalVMs] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves all virtual machine assignments for a specific user in your next-gen organization. The cmdlet returns both internal and optionally external VMs assigned to the user. Use the ExternalVMs parameter to include external VM assignments in the results.

## EXAMPLES

### EXAMPLE 1

# Retrieve internal VM assignments for a specific user
Get-HCSUserVMAssignment -UserId 203334b5-03a8-48b5-844e-e17094e76ba7

### EXAMPLE 2

# Retrieve all VM assignments including external VMs for a user
Get-HCSUserVMAssignment -UserId 203334b5-03a8-48b5-844e-e17094e76ba7 -ExternalVMs

## PARAMETERS

### -ExternalVMs

{{ Fill ExternalVMs Description }}

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: ''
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

{{ Fill OrgId Description }}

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

### -UserId

{{ Fill UserId Description }}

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

### System.Object

{{ Fill in the Description }}

## NOTES

{{ Fill in the Notes }}

## RELATED LINKS

{{ Fill in the related links here }}

