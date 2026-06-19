---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSPublishedApps
---

# Get-HCSPublishedApps

## SYNOPSIS

Retrieves All published app details  for a specific org

## SYNTAX

### __AllParameterSets

```
Get-HCSPublishedApps [[-OrgId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves all published applications configured in your next-gen organization. Published apps include applications installed from pool groups, manually published apps, and AppVolume-delivered apps on-demand. This cmdlet provides comprehensive details about each published application including its pool group associations and properties.

## EXAMPLES

### EXAMPLE 1

Get-HCSPublishedApps -OrgId f9b98412-658b-45db-a06b-000000000000

### EXAMPLE 2

Get-HCSPublishedApps -OrgId f9b98412-658b-45db-a06b-000000000000 | select AppName,@{N="PoolGroupName";E={$_.poolName}}

### EXAMPLE 3

$appinfo=Get-HCSPublishedApps -OrgId f9b98412-658b-45db-a06b-000000000000
$appinfo|Select AppName,@{N="AppPath";E={$_.applications.path}},@{N="AppVersion";E={$_.applications.version}},@{N="AppPublisher";E={$_.applications.publisher}},@{N="PoolGroup Name";E={$_.poolName}}

## PARAMETERS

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

