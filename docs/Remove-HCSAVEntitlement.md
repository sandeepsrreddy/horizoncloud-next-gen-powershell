---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Remove-HCSAVEntitlement
---

# Remove-HCSAVEntitlement

## SYNOPSIS

Removes App Volumes HCS entitlments.

## SYNTAX

### __AllParameterSets

```
Remove-HCSAVEntitlement [-OrgId] <string> [-AVEntitlementId] <string> [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Removes AppVolume entitlements for a specific user or group from your organization. This cmdlet deletes the entitlement association and revokes access to AppVolume resources. Specify the AVEntitlementId which identifies the user/group entitlement relationship to be removed.

## EXAMPLES

### EXAMPLE 1

# Remove the eititlement 
    Remove-HCSAVEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -AVEntitlementId 672bxxxxxx4exxd

## PARAMETERS

### -AVEntitlementId

Provide the entitlementId.
This parameter accepts one entitlement removal at a time 
AVentitlementId can be found using " Get-HCSAVEntitlement -orgId f9b98412-658b-45db-a06b-000000000000| select id,entityId,entityType,entitlementType | ft "
In the above GET command output , ID is AVEntitlementId , entityId is User / Group ID , entityType is user or group entitlement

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

### -OrgId

Long OrgId of the organization.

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

