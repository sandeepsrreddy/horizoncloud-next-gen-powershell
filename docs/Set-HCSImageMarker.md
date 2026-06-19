---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSImageMarker
---

# Set-HCSImageMarker

## SYNOPSIS

Set/update a marker on an image version in HCS.

## SYNTAX

### __AllParameterSets

```
Set-HCSImageMarker [[-OrgId] <string>] [[-ImageId] <string>] [[-VersionId] <string>]
 [-MarkerId] <string> [[-InputObject] <psobject>] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Set-HCSImageMarker cmdlet sets or updates a valid marker on a specific image version.
The MarkerId must be valid and retrieved from Get-HCSImageMarkers.
Accepts pipeline input
from Get-HCSImageVersion.

## EXAMPLES

### EXAMPLE 1

# First, find available markers for your image
Get-HCSImageMarkers -ImageId <ImageId>

# Then set a marker using its ID
Set-HCSImageMarker -OrgId <org> -ImageId <imgId> -VersionId <verId> -MarkerId <markerId>

### EXAMPLE 2

# Validate marker exists before setting
Get-HCSImageMarkers -ImageId 6889c28fd6e0296f9ba176bc -MarkerId 6889f9bd3569190af386a6af

# Set the marker
Set-HCSImageMarker -OrgId <org> -ImageId 6889c28fd6e0296f9ba176bc -VersionId 69959f211fe328b0d18c5297 -MarkerId 6889f9bd3569190af386a6af

### EXAMPLE 3

# Pipeline from Get-HCSImageVersion
Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | Set-HCSImageMarker -MarkerId <markerId>

## PARAMETERS

### -Confirm

Prompts you for confirmation before running the cmdlet.

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: ''
SupportsWildcards: false
Aliases:
- cf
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

### -ImageId

ID of the image stream.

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

### -InputObject

Pipeline input object containing ImageId, VersionId, and/or OrgId properties.

```yaml
Type: System.Management.Automation.PSObject
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 4
  IsRequired: false
  ValueFromPipeline: true
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -MarkerId

Mandatory.
The marker ID to set on the image version.
Retrieve using:
Get-HCSImageMarkers -ImageId <ImageId> -MarkerId <MarkerId>

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 3
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OrgId

Long organization ID.
If omitted the value is derived from the current access token.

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

### -VersionId

ID of the image version to update.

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -WhatIf

Runs the command in a mode that only reports what would happen without performing the actions.

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: ''
SupportsWildcards: false
Aliases:
- wi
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

