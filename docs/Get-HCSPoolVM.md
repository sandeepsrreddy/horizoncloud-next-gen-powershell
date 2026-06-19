---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSPoolVM
---

# Get-HCSPoolVM

## SYNOPSIS

Fetch all provisioned VM details in a specific pool of the Horizon next-gen environment.

## SYNTAX

### OrgId (Default)

```
Get-HCSPoolVM [[-OrgId] <string>] [[-PoolId] <string>] [[-PoolName] <string>] [[-VMId] <string>]
 [[-IncludeSessions] <bool>] [[-ExcludeAssignedVM] <bool>] [[-HibernateEnabled] <bool>]
 [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Retrieves information about the virtual machines (VMs) created in the next-gen system,
along with their configured properties.
Fetches all provisioned VMs based on the
specified PoolId or PoolName, with optional server-side filtering.

## EXAMPLES

### EXAMPLE 1

Get-HCSPoolVM -PoolId 66a2334g33xxxx

### EXAMPLE 2

Get-HCSPoolVM -PoolId 66a2334g33xxxx -VMId test-vm-001

### EXAMPLE 3

# Include session info alongside VM data
Get-HCSPoolVM -PoolId 66a2334g33xxxx -IncludeSessions $true

### EXAMPLE 4

# Exclude fully-occupied assigned VMs and only return non-hibernate VMs
Get-HCSPoolVM -PoolId 66a2334g33xxxx -ExcludeAssignedVM $true -HibernateEnabled $false

### EXAMPLE 5

# Get basic details of VMs in a pool
Get-HCSPoolVM -PoolId 66axxxxx | Select-Object id,powerState,lifecycleStatus,agentStatus,sessionPlacementStatus | Format-Table -AutoSize

### EXAMPLE 6

# List VMs with their image version
Get-HCSPoolVM -PoolName PoolA | Select-Object id,lifecycleStatus,powerState,haiAgentVersion,@{N="Image - Version";E={$imagedetails=($_.image);$pos=$imagedetails.IndexOf("/images/");$parts=(($imagedetails.SubString($pos+1)).Split("/"));$parts[1,3]}} | Format-Table

### EXAMPLE 7

# Count VMs by lifecycleStatus or power state
(Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.lifecycleStatus -eq "PROVISIONED" }).count
(Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.powerState -eq "poweredOn" -and $_.lifecycleStatus -eq "PROVISIONED" }).count
(Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.powerState -eq "poweredOff" -and $_.lifecycleStatus -eq "PROVISIONED" }).count
(Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.lifecycleStatus -eq "PROVISIONING" }).count

## PARAMETERS

### -ExcludeAssignedVM

Optional.
When $true, excludes VMs that are assigned to a user with no free sessions
(i.e.
fully occupied assigned VMs).
Accepts: $true or $false.
Omit to return all VMs regardless of assignment state.

```yaml
Type: System.Nullable`1[System.Boolean]
DefaultValue: ''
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

### -HibernateEnabled

Optional.
Filter VMs by hibernate enablement.
Accepts: $true (hibernate-enabled VMs only), $false (non-hibernated VMs only).
Omit to return all VMs regardless of hibernate state.

```yaml
Type: System.Nullable`1[System.Boolean]
DefaultValue: ''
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

### -IncludeSessions

Optional.
Include session information alongside VM details.
Accepts: $true or $false.
Omit to let the API use its default (no session data).

```yaml
Type: System.Nullable`1[System.Boolean]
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

### -OrgId

Organization ID (long OrgId).
If omitted, derived from the current access token.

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

### -PoolId

Pool ID for a specific pool.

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
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolName

Pool name.
Used to look up the PoolId automatically.
Not required if PoolId is provided.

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

### -VMId

Optional.
Provide a specific VM name/ID to retrieve details for that VM only.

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

