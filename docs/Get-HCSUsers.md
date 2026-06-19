---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSUsers
---

# Get-HCSUsers

## SYNOPSIS

Retrieves the user information from the associated identity provider (Azure Entra / WorkSpace ONE).

## SYNTAX

### __AllParameterSets

```
Get-HCSUsers [[-orgId] <string>] [[-userName] <string>] [[-firstName] <string>]
 [[-lastName] <string>] [[-domain] <string>] [[-userId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves user information synchronized from your linked identity provider, such as Azure Entra or WorkSpace ONE. When used with OrgId alone, it returns all users synchronized to the identity provider. Optional parameters enable filtering by username, first/last name, domain, or user ID for targeted user lookups.

## EXAMPLES

### EXAMPLE 1

Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -domain hcsops.com

### EXAMPLE 3

Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000  -UserName John

Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -domain hcsops.com -UserName John

### EXAMPLE 4

Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -UserId axx59xxxx2-2xx6d-4cxx-a095-18xxxxrb0fb4

## PARAMETERS

### -domain

It's an optional parmeter , Please provide fully qualified domain name Ex: hcsops.com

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

### -firstName

It's an optional parmeter , Once FirstName is provider output data filter out based on the FirstName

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

### -lastName

It's an optional parmeter , Once LastName is provider output data filter out based on the LastName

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
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -userId

It's an optional parmeter , Once userId is provider output data filter out based on the userId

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

### -userName

It's an optional parmeter , please provide Username to filter the output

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

