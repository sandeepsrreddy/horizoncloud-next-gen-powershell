---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSUserActivity
---

# Get-HCSUserActivity

## SYNOPSIS

Retrieves the User Activity details of a specific Org.

## SYNTAX

### __AllParameterSets

```
Get-HCSUserActivity [[-OrgId] <string>] [[-StartDate] <string>] [[-EndDate] <string>]
 [[-UserName] <string>] [[-VmName] <string>] [[-PoolName] <string>] [[-Filter] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves user activity records from Workspace ONE Intelligence for your organization within a specified time window. Defaults to the last 6 hours when no date range is provided. Supports filtering by username, VM name, pool name, or custom filter expressions for targeted activity analysis.

## EXAMPLES

### EXAMPLE 1

Get-HCSUserActivity

### EXAMPLE 2

Get-HCSUserActivity -StartDate "2024-11-25" -EndDate "2024-12-01"

### EXAMPLE 3

Get-HCSUserActivity -StartDate "2024-11-25" -EndDate "2024-12-01" -UserName User01

### EXAMPLE 4

Get-HCSUserActivity -StartDate "2024-11-25" -EndDate "2024-12-01" -VmName vm-001

### EXAMPLE 5

Get-HCSUserActivity -StartDate "2024-11-25" -EndDate "2024-12-01" -PoolName Dedicated01

## PARAMETERS

### -EndDate

Optional.
End of the activity window in yyyy-MM-dd format.
Defaults to now.
Cannot be used without -StartDate.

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

### -Filter

Optional.
Custom search expression.
See the API docs for supported syntax:
https://cloud-sg.horizon.omnissa.com/data-query-service/swagger-ui/index.html#/Data%20Query%20Service/getAll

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

### -PoolName

Optional.
Filter results to a specific pool (template) name.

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

### -StartDate

Optional.
Start of the activity window in yyyy-MM-dd format.
Defaults to 6 hours ago.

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

### -UserName

Optional.
Filter results to a specific end user.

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

### -VmName

Optional.
Filter results to a specific VM name.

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

