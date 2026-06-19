---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAvAppVersions
---

# Get-HCSAvAppVersions

## SYNOPSIS

Retrieves all AV Versions with applications for a specific org

## SYNTAX

### __AllParameterSets

```
Get-HCSAvAppVersions [[-OrgId] <string>] [[-Include_Applicaion] <bool>] [[-AppVersionId] <string>]
 [-Summary] [-ExportFriendly] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves information about AppVolume versions created in your next-gen environment along with optional application associations. When using the Include_Application parameter, it returns detailed properties of all applications linked to each version. This cmdlet supports summary and export-friendly formats for reporting and inventory purposes.

## EXAMPLES

### EXAMPLE 1

Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary | ft -AutoSize

### EXAMPLE 3

Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 -ExportFriendly | Export-Csv -Path .\AppVersions.csv -NoTypeInformation

### EXAMPLE 4

Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 -$Include_AppVersion $true

### EXAMPLE 5

Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,version,lifecycleStage,deliveryMode

### EXAMPLE 6

$avinfo=Get-HCSAvApps -OrgId f9b98412-658b-45db-a06b-000000000000
$avinfo|select Name,version,lifecycleStage,deliveryMode,@{N="Package FilesharePath";E={$_.packages.sourceUri}},@{N="ProviderInstance";E={$_.packages.providerInstanceIds}},@{N="PackageName";E={$_.packages.filename}},@{N="PackageSizeInMB";E={[math]::Round(($_.packages.fileSize)/1MB,2)}} | Format-Table

## PARAMETERS

### -AppVersionId

{{ Fill AppVersionId Description }}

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

### -ExportFriendly

Returns the same summary fields as -Summary but with all multi-value fields
flattened to semicolon-separated strings.
Ideal for piping to Export-Csv.
Can be used with or without -Summary.

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: False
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

### -Include_Applicaion

{{ Fill Include_Applicaion Description }}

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

### -Summary

Returns a condensed table view with key fields:
AppVersionId, Name, ApplicationId, Version, LifecycleStage, DeliveryMode,
Marker, FileName, FileSizeInMB, ProviderInstanceIds, DisplayStatus.

```yaml
Type: System.Management.Automation.SwitchParameter
DefaultValue: False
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

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

