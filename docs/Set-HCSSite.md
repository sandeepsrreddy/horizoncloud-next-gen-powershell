---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSSite
---

# Set-HCSSite

## SYNOPSIS

Updates the Edge with a site mapping

## SYNTAX

### __AllParameterSets

```
Set-HCSSite [-OrgId] <string> [-SiteId] <string> [-EdgeDeploymentId] <string> [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Associates a site with an Edge deployment for regional access and failover configuration. This cmdlet establishes the mapping between a logical site and the physical Edge appliance providing gateway services. The operation will fail if the Edge is already tied to an existing site, ensuring one-to-one site-edge relationships.

## EXAMPLES

### EXAMPLE 1

# Associate a site with an edge deployment
Set-HCSSite -OrgId f9b98412-658b-45db-a06b-000000000000 -SiteId "699736406808cbba4425ccff" -EdgeDeploymentId "6978a1234567890abcdef001"

### EXAMPLE 2

# Map another site to a different edge for multi-region deployment
Set-HCSSite -OrgId "f9b98412-658b-45db-a06b-000000000000" -SiteId "699736406808cbba4425ccaa" -EdgeDeploymentId "6979b5678901234567890abc"

## PARAMETERS

### -EdgeDeploymentId

provide the EdgeId -> get-HCSEdge will help with Edge Deployment Id

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 2
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -OrgId

{{ Fill OrgId Description }}

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SiteId

provide the SiteId -> Get-HCSSite will help you with sites information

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

