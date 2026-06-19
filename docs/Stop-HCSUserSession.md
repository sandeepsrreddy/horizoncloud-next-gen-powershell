---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Stop-HCSUserSession
---

# Stop-HCSUserSession

## SYNOPSIS

Log-off the usersession either connected / dis-connected

## SYNTAX

### __AllParameterSets

```
Stop-HCSUserSession [[-OrgId] <string>] [-VMId] <string> [[-UserId] <string>] [[-PoolId] <string>]
 [[-SessionType] <string>] [[-DspecId] <string>] [[-AgentSessionGuid] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Terminates an active user session on a virtual machine, forcibly logging off connected or disconnected clients. This cmdlet supports termination by VMId alone or with additional session context parameters for precise targeting. Session termination is immediate and can be used for session cleanup, user logoff, or maintenance scenarios.

## EXAMPLES

### EXAMPLE 1

Stop-HCSUserSession -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 66a2334g33xxxx -VMId "vdi001"

### EXAMPLE 2

# Terminate a specific user session with agent session GUID
Stop-HCSUserSession -OrgId f9b98412-658b-45db-a06b-000000000000 -VMId "vdi001" -UserId "john.doe" -AgentSessionGuid "a1b2c3d4-e5f6-7890-abcd-ef1234567890"

## PARAMETERS

### -AgentSessionGuid

Optional parameter - Provide the AgentSessionGuid for the specific user session

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 6
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -DspecId

Optional parameter - Provide the DspecId for the specific user session

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 5
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OrgId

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
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolId

Please provide the poolid for a specific pool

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

### -SessionType

Optional parameter - Provide the session type, Allowed values are "DESKTOP" or "APPLICATION"

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 4
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -UserId

Please provide the UserId for the specific user session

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

### -VMId

Please provide the VMName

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

