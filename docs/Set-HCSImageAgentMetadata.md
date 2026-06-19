---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSImageAgentMetadata
---

# Set-HCSImageAgentMetadata

## SYNOPSIS

Set Horizon Agent metadata/features on an image version in HCS.

## SYNTAX

### __AllParameterSets

```
Set-HCSImageAgentMetadata [[-OrgId] <string>] [[-ImageId] <string>] [[-VersionId] <string>]
 [-Features] <string[]> [[-InputObject] <psobject>] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Set-HCSImageAgentMetadata cmdlet sets or updates the Horizon Agent metadata and features
on a specific image version.
Customers can customize the features array based on their
requirements or copy settings from another image version.
Accepts pipeline input from
Get-HCSImageVersion.

## EXAMPLES

### EXAMPLE 1

# Set agent features on an image version
Set-HCSImageAgentMetadata -OrgId <org> -ImageId <imgId> -VersionId <verId> `
    -Features @('DEM', 'ClientDriveRedirection', 'PerfTracker', 'HelpDesk', 'RTAV', 'PrintRedir')

### EXAMPLE 2

# Set all available features
Set-HCSImageAgentMetadata -OrgId <org> -ImageId <imgId> -VersionId <verId> `
    -Features @('AvAgentInstall', 'ClientDriveRedirection', 'Core', 'DEM', 'HelpDesk', 'GEOREDIR', `
               'PerfTracker', 'PrintRedir', 'RDP', 'RDSH3D', 'RTAV', 'ScannerRedirection', 'SDOSensor', `
               'SmartCard', 'SerialPortRedirection', 'TSMMR', 'URLRedirection', 'USB')

### EXAMPLE 3

# Copy features from another image version and apply to current version
$sourceMetadata = Get-HCSImageVersion -OrgId <org> -ImageId <sourceImgId> -VersionId <sourceVerId>
$features = $sourceMetadata.horizonAgentMetaData.features
Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | `
    Set-HCSImageAgentMetadata -Features $features

### EXAMPLE 4

# Pipeline from Get-HCSImageVersion
Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | `
    Set-HCSImageAgentMetadata -Features @('DEM', 'RTAV')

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

### -Features

Array of Horizon Agent features to include.
Available features:
'AvAgentInstall', 'ClientDriveRedirection', 'Core', 'DEM', 'HelpDesk', 'GEOREDIR',
'PerfTracker', 'PrintRedir', 'RDP', 'RDSH3D', 'RTAV', 'ScannerRedirection', 'SDOSensor',
'SmartCard', 'SerialPortRedirection', 'TSMMR', 'URLRedirection', 'USB'

```yaml
Type: System.String[]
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

