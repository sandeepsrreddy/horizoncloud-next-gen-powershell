---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSEdge
---

# Set-HCSEdge

## SYNOPSIS

Updates an existing Edge deployment.

## SYNTAX

### __AllParameterSets

```
Set-HCSEdge [[-OrgId] <string>] [[-Id] <string>] [[-Name] <string>] [[-Description] <string>]
 [[-ssoConfigurations] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Updates one or more properties of an existing Edge deployment.
Supports pipeline input from Get-HCSEdge (use -EdgeDeploymentId to ensure a single object is returned).
Can also be called directly by providing -OrgId and -Id.
At least one of -Name, -Description, or -ssoConfigurations must be specified.

## EXAMPLES

### EXAMPLE 1

# Update Edge name via pipeline
Get-HCSEdge -EdgeDeploymentId 677fa6f30ab0067dc606ad25 | Set-HCSEdge -Name "New-Edge-Name"

### EXAMPLE 2

# Update description directly
Set-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Id 677fa6f30ab0067dc606ad25 -Description "Updated description"

### EXAMPLE 3

# Assign SSO configuration
Set-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Id 677fa6f30ab0067dc606ad25 -ssoConfigurations "64529a78310c1f272dd55bac"

### EXAMPLE 4

# Remove SSO configuration
Set-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Id 677fa6f30ab0067dc606ad25 -ssoConfigurations ""

## PARAMETERS

### -Description

New description for the Edge deployment.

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

### -Id

The unique Edge deployment ID.
Accepts pipeline input from Get-HCSEdge.
Use Get-HCSEdge to retrieve the correct ID.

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Name

New display name for the Edge deployment.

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

The OrgId of the organization.
Accepts pipeline input from Get-HCSEdge.
If not provided directly, it is derived from the token context.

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ssoConfigurations

SSO configuration ID from Get-HCSSsoConfig.
Pass an empty string "" to remove SSO.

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

### System.String

{{ Fill in the Description }}

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

