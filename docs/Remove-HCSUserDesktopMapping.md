---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Remove-HCSUserDesktopMapping
---

# Remove-HCSUserDesktopMapping

## SYNOPSIS

Removes (deassigns) a user-to-desktop mapping from a dedicated pool.

## SYNTAX

### __AllParameterSets

```
Remove-HCSUserDesktopMapping [-PoolGroupId] <string> [-VMId] <string> [-UserId] <string>
 [[-PoolId] <string>] [[-OrgId] <string>] [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Deassigns a user from their assigned VM in a dedicated pool group using the HCS bulk deassign API.
Supported only for DEDICATED pool groups — will abort for FLOATING/shared pools.

Validation chain before removal:
  1.
Pool group is retrieved and checked for templateType = DEDICATED
  2.
The mapping is verified to exist via Get-HCSUserDesktopMapping
  3.
A confirmation prompt is shown (ConfirmImpact = High) unless -Force -Confirm:$false is used

WARNING: Deassigning a user from a dedicated VM may trigger immediate VM recreation.
Depending on the image version added to the pool, if the existing VM image version and the pool image version aren't the same, recreation will happen immediately.
Always confirm the impact before proceeding.

PoolId is auto-resolved from the pool group's single template if not supplied.

## EXAMPLES

### EXAMPLE 1

# Safe removal — prompts for confirmation
Remove-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9'

### EXAMPLE 2

# Force removal without any prompt
Remove-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9' -Force -Confirm:$false

### EXAMPLE 3

# Preview what would happen without making any change
Remove-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9' -WhatIf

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

Suppresses all confirmation prompts.
Combine with -Confirm:$false for fully silent removal.
WARNING: Use with caution — this will immediately trigger the deassign without any prompt.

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

Long OrgId of the organization.
If omitted, derived from the current access token.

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

### -PoolGroupId

The Pool Group ID the mapping belongs to.
Maps to 'poolId' in the API payload.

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

### -PoolId

Optional.
The pool (template) ID.
Maps to 'templateId' in the payload.
Auto-resolved from the pool group if it has exactly one template.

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

### -UserId

The GUID of the user to deassign.
Use Get-HCSUsers -UserName <name> to look this up.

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

### -VMId

The VM name or ID currently assigned to the user.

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

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

