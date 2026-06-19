---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSUserDesktopMapping
---

# New-HCSUserDesktopMapping

## SYNOPSIS

Assigns a user to a specific VM in a Pool Group (dedicated desktop mapping).

## SYNTAX

### __AllParameterSets

```
New-HCSUserDesktopMapping [-PoolGroupId] <string> [-VMId] <string> [-UserId] <string>
 [[-UserName] <string>] [[-PoolId] <string>] [[-OrgId] <string>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates a user-to-desktop mapping by calling the HCS bulk user-desktop mapping API.
The user, pool group, and pool (template) are all validated before the mapping is created.

If -PoolId is omitted the cmdlet automatically resolves it from the pool group's template list.
If the pool group has more than one template you must supply -PoolId explicitly.

userName is resolved automatically from -UserId via Get-HCSUsers.

## EXAMPLES

### EXAMPLE 1

New-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9'

### EXAMPLE 2

New-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9' -UserName 'sandeep'

### EXAMPLE 3

New-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -PoolId '6979a53c88c0cd0d8eea7f04' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9'

## PARAMETERS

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
  Position: 5
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolGroupId

The Pool Group ID the VM belongs to.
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
The pool (template) ID within the pool group.
Maps to 'templateId' in the payload.
If omitted and the pool group has exactly one template, that template is used automatically.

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

### -UserId

The user's GUID/ID.
Use Get-HCSUsers -UserName <name> to look this up.
Since search through userName is not a good choice for validation, this cmdlet requires the UserId to be provided directly.
The cmdlet then looks up the userName for this UserId and includes it in the payload for better readability of the mapping.
This also allows for an optional cross-check against a provided -UserName for added safety.
UserName through search will list all the matching users so it's not a good choice for validation, hence requiring UserId is a safer approach.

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

### -UserName

Optional.
If provided, cross-checked against the userName returned by Get-HCSUsers for the given UserId.
The mapping is aborted if there is a mismatch, acting as an extra safety check.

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

### -VMId

The VM name or ID to assign to the user.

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

