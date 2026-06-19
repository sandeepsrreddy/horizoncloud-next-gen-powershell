---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSImageVersion
---

# Get-HCSImageVersion

## SYNOPSIS

Retrieves ImageVersion details of a  particular image

## SYNTAX

### __AllParameterSets

```
Get-HCSImageVersion [[-ImageId] <string>] [-OrgId <string>] [-VersionId <string>]
 [-InputObject <psobject>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves detailed version information for a specific image in your next-gen environment. You can query all versions for an image or filter by a specific VersionId for targeted queries. This cmdlet supports pipeline input from Get-HCSImages for streamlined image version enumeration workflows.

## EXAMPLES

### EXAMPLE 1

Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65

### EXAMPLE 2

Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65

Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -VersionId 67h67y089f3c5

Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 675xxxxa7929 | Select @{N="Version Name";E={$_.name}},@{N="Versionid";E={$_.id}},@{N="ImageId";E={$_.streamId}},State,Status | ft

Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 67583aa939727a6247ea7929 | Select @{N="Version Name";E={$_.name}},@{N="VersionId";E={$_.id}},State,@{N="MarkerId";E={$_.markers.id}},@{N="MarkerName";E={$_.markers.name}} | ft

### EXAMPLE 3

# Pipeline example: request versions for an image streamed from Get-HCSImages
Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageVersion

### EXAMPLE 4

# Pipeline example:
Get-HCSImages -ImageId 654af97e77086202bd90ee35 | Get-HCSImageVersion | Select-Object id,name, state,status,@{Name = 'versionHistory'; Expression = { ($_.versionHistory | ForEach-Object { $_.ToString().Trim() }) -join ' >> ' }},updatedAt | ft

### EXAMPLE 5

ImageVersion, marker details
Get-HCSImageVersion| select id,@{N="ImageId";E={$_.streamId}},name,@{N="agentversion";E={$_.options.agents.agentversion}},@{N="markerId";E={$_.markers.id}},@{N="markerName";E={$_.markers.name}},status,Description | ft -AutoSize

## PARAMETERS

### -ImageId

Please specify the ImageId for which you need to retrieve the ImageVersions.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- Id
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -InputObject

{{ Fill InputObject Description }}

```yaml
Type: System.Management.Automation.PSObject
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: Named
  IsRequired: false
  ValueFromPipeline: true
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
  Position: Named
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -VersionId

Please specify the VersionId for which you need to retrieve the ImageVersions.

```yaml
Type: System.String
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

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable,
-InformationAction, -InformationVariable, -OutBuffer, -OutVariable, -PipelineVariable,
-ProgressAction, -Verbose, -WarningAction, and -WarningVariable. For more information, see
[about_CommonParameters](https://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.String

{{ Fill in the Description }}

### System.Management.Automation.PSObject

{{ Fill in the Description }}

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

