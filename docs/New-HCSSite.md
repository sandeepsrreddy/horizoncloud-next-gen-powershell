---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSSite
---

# New-HCSSite

## SYNOPSIS

Creates a New Site with provided parameters in next-gen Org

## SYNTAX

### __AllParameterSets

```
New-HCSSite [[-OrgId] <string>] [-SiteName] <string> [[-Description] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates a new site in your next-gen organization for managing user and resource associations. Sites define logical groupings used to associate users or user groups with specific resources. Once created, sites can be assigned as home sites to manage end-user connection requests and resource availability.

## EXAMPLES

### EXAMPLE 1

# Create a new site with name only
New-HCSSite -OrgId f9b98412-658b-45db-a06b-000000000000 -SiteName "North America"

### EXAMPLE 2

# Create a new site with name and description
New-HCSSite -OrgId f9b98412-658b-45db-a06b-000000000000 -SiteName "West Coast" -Description "San Francisco, Los Angeles, Seattle region"

## PARAMETERS

### -Description

Optional parameter - add a description to the site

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

The long OrgId for the organization.
Please copy and input the OrgId into this parameter.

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

### -SiteName

Name of the Site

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

