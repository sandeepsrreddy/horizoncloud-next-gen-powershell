---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSUserDesktopMapping
---

# Get-HCSUserDesktopMapping

## SYNOPSIS

Retrieves user-to-desktop mapping details with flexible filtering.

## SYNTAX

### __AllParameterSets

```
Get-HCSUserDesktopMapping [[-OrgId] <string>] [[-PoolId] <string>] [[-PoolGroupId] <string>]
 [[-UserId] <string>] [[-EntitlementId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Queries the HCS user-desktop-mapping API and returns all matching mappings.
Any combination of the optional filter parameters can be supplied together.
All results are paginated internally and returned as a flat list.

Filter parameter → API query key mapping:
  -PoolId         → templateId
  -PoolGroupId    → poolId
  -UserId         → userId
  -EntitlementId  → entitlementId

Filter combinations (examples):
  OrgId only                    → all mappings in the org
  OrgId + PoolId                → mappings for that pool/template
  OrgId + PoolGroupId           → mappings for that pool group
  OrgId + UserId                → all mappings for that user
  OrgId + EntitlementId         → mappings for that entitlement
  OrgId + UserId + PoolId       → user's mapping in a specific pool
  OrgId + UserId + PoolGroupId  → user's mappings in a specific pool group
  All combined                  → narrowest possible filter

## EXAMPLES

### EXAMPLE 1

# All mappings in the org
Get-HCSUserDesktopMapping

### EXAMPLE 2

# Mappings for a specific pool
Get-HCSUserDesktopMapping -PoolId '6979a53c88c0cd0d8eea7f04'

### EXAMPLE 3

# Mappings for a specific pool group
Get-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814'

### EXAMPLE 4

# All mappings for a specific user
Get-HCSUserDesktopMapping -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9'

### EXAMPLE 5

# User's mapping in a specific pool
Get-HCSUserDesktopMapping -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9' -PoolId '6979a53c88c0cd0d8eea7f04'

### EXAMPLE 6

# Narrowest filter — user + pool group + entitlement
Get-HCSUserDesktopMapping -UserId 'f5ca49db-...' -PoolGroupId '6979a55...' -EntitlementId 'ent-abc123'

## PARAMETERS

### -EntitlementId

Optional.
Filter mappings for a specific entitlement ID.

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
  Position: 0
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolGroupId

Optional.
Filter by pool group ID.
Maps to 'poolId' in the API query.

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

### -PoolId

Optional.
Filter by pool (template) ID.
Maps to 'templateId' in the API query.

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

### -UserId

Optional.
Filter mappings for a specific user GUID.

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

