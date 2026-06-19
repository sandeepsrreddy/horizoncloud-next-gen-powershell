---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Remove-HCSUAGDeployment
---

# Remove-HCSUAGDeployment

## SYNOPSIS

Removes a UAG deployment from the Horizon Cloud Service.

## SYNTAX

### __AllParameterSets

```
Remove-HCSUAGDeployment [-UAGDeploymentId] <string> [[-OrgId] <string>] [-Force] [-WhatIf]
 [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Deletes a specific UAG deployment by ID.
Prompts for confirmation unless -Force is used.
Supports pipeline input from Get-HCSUAGDeployment.
The deployment name is shown in the
confirmation prompt for clarity.
Use -WhatIf to preview the action without deleting.

## EXAMPLES

### EXAMPLE 1

# Remove with confirmation
Remove-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -UAGDeploymentId abc-123

### EXAMPLE 2

# Remove without confirmation (forced)
Remove-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -UAGDeploymentId abc-123 -Force

### EXAMPLE 3

# Preview deletion via pipeline (WhatIf)
Get-HCSUAGDeployment -UAGDeploymentId abc-123 | Remove-HCSUAGDeployment -WhatIf

### EXAMPLE 4

# Remove via pipeline
Get-HCSUAGDeployment -UAGDeploymentId abc-123 | Remove-HCSUAGDeployment -Force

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

### -Force

Skips the ShouldProcess confirmation prompt and sends force=true to the API,
which removes the deployment even if dependencies exist.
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

The OrgId of the organization.
Accepts pipeline input from Get-HCSUAGDeployment.
If not provided, it is derived from the token context.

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

### -UAGDeploymentId

The ID of the UAG deployment to remove.
Accepts pipeline input from Get-HCSUAGDeployment (via .id property).
Use Get-HCSUAGDeployment to retrieve valid deployment IDs.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases:
- id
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

## RELATED LINKS

{{ Fill in the related links here }}

