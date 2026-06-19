---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Remove-HCSEdge
---

# Remove-HCSEdge

## SYNOPSIS

Removes an Edge deployment from Horizon Cloud Service.

## SYNTAX

### __AllParameterSets

```
Remove-HCSEdge [-EdgeDeploymentId] <string> [[-OrgId] <string>] [-Force] [-WhatIf] [-Confirm]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Deletes a specified Edge deployment.
The Edge ID is validated before deletion.
By default, confirmation is required via PowerShell's standard -Confirm prompt (ConfirmImpact = High).
Use -Force to skip confirmation and bypass dependency checks on the API side.
Supports -WhatIf to preview the deletion without executing it.

## EXAMPLES

### EXAMPLE 1

Remove-HCSEdge -EdgeDeploymentId "abc-123"

Prompts for confirmation before removing the Edge deployment.
OrgId is derived from the Access Token automatically.

### EXAMPLE 2

Remove-HCSEdge -EdgeDeploymentId "abc-123" -OrgId "f9b98412-658b-45db-a06b-000000000000" -Force

Removes the Edge deployment immediately, skipping confirmation and bypassing dependency checks.

### EXAMPLE 3

Remove-HCSEdge -EdgeDeploymentId "abc-123" -WhatIf

Shows what would happen without actually deleting anything.

### EXAMPLE 4

Get-HCSEdge | Where-Object { $_.name -eq "MyEdge" } | Remove-HCSEdge

Pipes an Edge object directly into Remove-HCSEdge.
Prompts for confirmation.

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

### -EdgeDeploymentId

The Edge Deployment ID to delete.
Use Get-HCSEdge to retrieve valid IDs.
Accepts pipeline input by property name.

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Force

Skips the ShouldProcess confirmation prompt and passes force=true to the API,
which bypasses dependency checks.
Use with caution.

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

### -OrgId

The long OrgId for the organization.
If not provided, it is automatically derived from the Access Token context.
Accepts pipeline input by property name.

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

## OUTPUTS

## NOTES

Use -WhatIf to preview what would be deleted without making any changes.
Use -Confirm:$false to suppress the confirmation prompt without -Force.
The API force flag controls server-side dependency bypassing; omitting -Force
still prompts for confirmation but sends force=false to the API.


## RELATED LINKS

{{ Fill in the related links here }}

