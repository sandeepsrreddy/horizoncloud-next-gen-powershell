---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAdminActivity
---

# Get-HCSAdminActivity

## SYNOPSIS

Retrieves Admin Activity details for a specific Org.

## SYNTAX

### __AllParameterSets

```
Get-HCSAdminActivity [[-OrgId] <string>] [[-StartDate] <string>] [[-EndDate] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves admin activity records from the Horizon Activity Manager for a given organization within a specified time window. When no date parameters are provided, the cmdlet defaults to returning activities from the last 24 hours. This is useful for auditing administrative actions and monitoring organizational changes in next-gen environments.

## EXAMPLES

### EXAMPLE 1

Get-HCSAdminActivity

### EXAMPLE 2

Get-HCSAdminActivity -StartDate "2024-11-25" -EndDate "2024-12-01"

### EXAMPLE 3

#Last 7 days of admin activity
Get-HCSAdminActivity -StartDate (Get-Date).AddDays(-7).ToString("yyyy-MM-dd")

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

### -OrgId

Organization ID.
If omitted, derived from the current access token.
If `-OrgId` is not supplied, the cmdlet resolves the organization from the validated AccessToken (the `orgId` claim or equivalent); if the token does not contain an organization identifier the cmdlet returns an error.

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

### -StartDate

Optional.
Start of the activity window in yyyy-MM-dd format.
Defaults to 24 hours ago.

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

