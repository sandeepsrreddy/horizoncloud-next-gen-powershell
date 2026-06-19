---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAVApps
---

# Get-HCSAVApps

## SYNOPSIS

Retrieves all AV applications for a specific org.

## SYNTAX

### __AllParameterSets

```
Get-HCSAVApps [[-OrgId] <string>] [[-Include_AppVersion] <bool>] [[-ApplicationId] <string>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves AppVolume (AV) applications available in your organization with optional version details. By default, the cmdlet returns a fast lightweight list with Include_AppVersion set to $false. Set Include_AppVersion to $true only when you need complete nested version and package details for comprehensive application inventory.

## EXAMPLES

### EXAMPLE 1

Get-HCSAVApps -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSAVApps -OrgId f9b98412-658b-45db-a06b-000000000000 -Include_AppVersion $true

### EXAMPLE 3

Get-HCSAVApps -OrgId f9b98412-658b-45db-a06b-000000000000 -ApplicationId 6xxxxxxxx

## PARAMETERS

### -ApplicationId

Optional.
Retrieve details for a specific application by its ID.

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

### -Include_AppVersion

Specifies whether to include complete app version details.
Default: $false.
Set to $true to retrieve full nested data (versions, packages, etc.) — note this is slower.

```yaml
Type: System.Boolean
DefaultValue: False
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

### -OrgId

Long OrgId of the organization.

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

