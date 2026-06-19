---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Publish-HCSImage
---

# Publish-HCSImage

## SYNOPSIS

Publish an image version in HCS.

## SYNTAX

### __AllParameterSets

```
Publish-HCSImage [[-OrgId] <string>] [[-ImageId] <string>] [[-VersionId] <string>]
 [[-InputObject] <psobject>] [[-Description] <string>] [[-EnablePublishErrorRecovery] <bool>]
 [[-ValidateImage] <bool>] [[-DestinationEdges] <string>] [[-HorizonAgentFeatures] <string[]>]
 [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Publish-HCSImage cmdlet publishes an existing optimized image version to one or more
provider edges.
All parameters other than OrgId, ImageId and VersionId are optional and
have sensible defaults.
The function accepts pipeline input from Get-HCSImageVersion.

## EXAMPLES

### EXAMPLE 1

# Basic publish – replicate to all edges with defaults
Publish-HCSImage -OrgId <org> -ImageId <imgId> -VersionId <verId>

### EXAMPLE 2

# Pipeline from Get-HCSImageVersion
Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | Publish-HCSImage

### EXAMPLE 3

# Publish with error recovery enabled, source provider only
Publish-HCSImage -OrgId <org> -ImageId <imgId> -VersionId <verId> -EnablePublishErrorRecovery $true -DestinationEdges SourceOnly

### EXAMPLE 4

# Publish with all Horizon Agent features
Publish-HCSImage -OrgId <org> -ImageId <imgId> -VersionId <verId> `
    -HorizonAgentFeatures @('DEM','AvAgentInstall','ClientDriveRedirection','PerfTracker','HelpDesk','RTAV','PrintRedir','GEOREDIR','SmartCard','USB','URLRedirection','SerialPortRedirection','ScannerRedirection','SDOSensor')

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

### -Description

Optional description for the publish operation.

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

### -DestinationEdges

Controls replica distribution.
  SourceOnly – publish only to the source provider (no replicas).
  Multiple   – replicate to all other Azure provider edges (default).

```yaml
Type: System.String
DefaultValue: Multiple
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 7
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -EnablePublishErrorRecovery

When $true the temporary import VM is preserved in Azure if publish fails, allowing
manual recovery.
Maps to publishWithResiliency in the API payload.
Default: $false.

```yaml
Type: System.Boolean
DefaultValue: False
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

### -HorizonAgentFeatures

List of Horizon Agent features to install.
Defaults to the standard set:
DEM, ClientDriveRedirection, PerfTracker, HelpDesk, RTAV, PrintRedir.
Pass the full set to include all available features:
DEM, AvAgentInstall, ClientDriveRedirection, PerfTracker, HelpDesk, RTAV,
PrintRedir, GEOREDIR, SmartCard, USB, URLRedirection, SerialPortRedirection,
ScannerRedirection, SDOSensor.

```yaml
Type: System.String[]
DefaultValue: "@('DEM', 'ClientDriveRedirection', 'PerfTracker', 'HelpDesk', 'RTAV', 'PrintRedir')"
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 8
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -ImageId

ID of the image stream to publish.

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

{{ Fill InputObject Description }}

```yaml
Type: System.Management.Automation.PSObject
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 3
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

### -ValidateImage

When $true a temporary Studio pool is spun up on a preferred subnet to validate agent
connectivity before the publish completes.
Default: $false.

```yaml
Type: System.Boolean
DefaultValue: False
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

### -VersionId

ID of the image version to publish.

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

