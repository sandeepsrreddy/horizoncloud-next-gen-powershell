---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: New-HCSPoolGroup
---

# New-HCSPoolGroup

## SYNOPSIS

Creates a New PoolGroup with provided parameters in next-gen Org

## SYNTAX

### JsonInput

```
New-HCSPoolGroup [[-JsonFilePath] <string>] [-PoolId <string>] [-PoolType <string>]
 [-PoolGroupType <string>] [-Name <string>] [-DisplayName <string>] [-edgeDeploymentId <string>]
 [-edgeDeploymentName <string>] [-DataCenterId <string>] [-OrgId <string>] [-EnableSSO <bool>]
 [-PowerManagementType <string>] [-PowerManagementMode <string>] [-AlwaysPoweredOnVMPercent <int>]
 [-LogoffDisconnectedSessions <string>] [-AutomaticLogoffMinutes <int>]
 [-MaximumSessionLifetime <int>] [-IdleSessionTimeout <int>] [-ShowMachineName <bool>]
 [-SupportedDisplayProtocols <string>] [-PreferredClientType <string>] [-Scope <string>]
 [-connectionAffinity <string>] [-PowerProtect <int>] [-directConnect <bool>] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Creates a New PoolGroup with provided parameters in next-gen Org    
If a JSON payload exists, there is no need to pass any parameters, as the cmdlet will read the information from the JSON file and create the pool accordingly.
However, if the JSON parameters are not provided, you must pass the following mandatory parameters:
    rgId,Name,PoolGroupType,PoolType,PoolId,PowerManagementType,PowerManagementMode,AlwaysPoweredOnVMPercent,LogoffDisconnectedSessions

## EXAMPLES

### EXAMPLE 1

# PoolGroup creation by providing JSON file

New-HCSPoolGroup -JsonFilePath "C:/temp/new-poolgroup-01.json" -Verbose

# PoolGroup Creation with Mandatory parameters

    New-HCSPoolGroup -Name P02 -PoolGroupType DESKTOP -PoolType FLOATING -PoolId 675040dxxx645774xxe -PowerManagementType NonOccupancy -AlwaysPoweredOnVMPercent 10 -LogoffDisconnectedSessions AFTER -OrgId f9b98412-658b-45db-a06b-000000000000 -Verbose

## PARAMETERS

### -AlwaysPoweredOnVMPercent

Provide the a value so that AlwaysPoweredOnVMPercent vm's will be always poweredON

```yaml
Type: System.Int32
DefaultValue: 0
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

### -AutomaticLogoffMinutes

Optional paramter,Provide AutomaticLogoffMinutes for the poolgroup
Default value is set to '120'

```yaml
Type: System.Int32
DefaultValue: 120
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

### -connectionAffinity

Optional paramter - Provide the connectionAffinity fro user logins .
allowed values are 'NEAREST_SITE', 'HOME_SITE'
Default value is set to 'NEAREST_SITE'

```yaml
Type: System.String
DefaultValue: NEAREST_SITE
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

### -DataCenterId

Provide the datacenter ID - it's an optional parameter since we will get this info from the pool id parameter

```yaml
Type: System.String
DefaultValue: ''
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

### -directConnect

Optional paramter, The Boolean value defaults to $false.
Set it to $true if UAG needs to be bypassed

```yaml
Type: System.Boolean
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

### -DisplayName

DisplayName of the PoolGroup , Name & displayname can be different

```yaml
Type: System.String
DefaultValue: ''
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

### -edgeDeploymentId

Provide the edgeDeploymentId
Get-HCSEdge cmdlet will be useful to get this information

```yaml
Type: System.String
DefaultValue: ''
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

### -edgeDeploymentName

Provide the edgeDeploymentName of the  edgeDeploymentId

```yaml
Type: System.String
DefaultValue: ''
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

### -EnableSSO

Optional paramter - The Boolean value defaults to $true , if SSO not required on the specific poolgroup set it as $false

```yaml
Type: System.Boolean
DefaultValue: True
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

### -IdleSessionTimeout

Optional paramter,Provide IdleSessionTimeout for the poolgroup
Default value is set to '10080'

```yaml
Type: System.Int32
DefaultValue: 10080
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

### -JsonFilePath

Provide the path to JSON file

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: JsonInput
  Position: 0
  IsRequired: false
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -LogoffDisconnectedSessions

Provide LogoffDisconnectedSessions, allowed values are 'IMMEDIATELY', 'NEVER', 'AFTER'
If the parameter set to AFTER then "AutomaticLogoffMinutes" needs to be set

```yaml
Type: System.String
DefaultValue: ''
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

### -MaximumSessionLifetime

Optional paramter,Provide MaximumSessionLifetime for the poolgroup
Default value is set to '10080'

```yaml
Type: System.Int32
DefaultValue: 10080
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

### -Name

Name of the PoolGroup.

```yaml
Type: System.String
DefaultValue: ''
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
Please copy and input the OrgId into this parameter.

```yaml
Type: System.String
DefaultValue: ''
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

### -PoolGroupType

Provide the PoolGroupType - allowed values are 'DESKTOP', 'APPLICATION', 'DESKTOP_APPLICATION'

```yaml
Type: System.String
DefaultValue: ''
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

### -PoolId

Provide the poolID of the pool to be associated with this poolGroup

```yaml
Type: System.String
DefaultValue: ''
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

### -PoolType

Provide the poolType - allowed values are 'FLOATING', 'DEDICATED', 'MULTI_SESSION'

```yaml
Type: System.String
DefaultValue: ''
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

### -PowerManagementMode

Provide the PowerManagementMode - allowed values are 'Performence', 'Balanced', 'Cost'.
Performence - Optimized for Performence , Cost - Optimized for Cost and Balanced.

```yaml
Type: System.String
DefaultValue: Balanced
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

### -PowerManagementType

Provide the PowerManagementType - allowed values are 'Occupancy', 'NonOccupancy'.

```yaml
Type: System.String
DefaultValue: ''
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

### -PowerProtect

Optional paramter - Provide the PowerProtect values - Maximum allowed value is 60 mins
Default value is set to 30 mins.

```yaml
Type: System.Int32
DefaultValue: 30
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

### -PreferredClientType

Optional paramter - Provide the PreferredClientType, allowed values are 'HORIZON_CLIENT', 'BROWSER'
Default value is set to 'HORIZON_CLIENT'

```yaml
Type: System.String
DefaultValue: HORIZON_CLIENT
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

### -Scope

Optional paramter - Provide the Scope , allowed values are 'ALL_SITES', 'ONE_SITE'
Default value is set to 'ALL_SITES'

```yaml
Type: System.String
DefaultValue: ALL_SITES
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

### -ShowMachineName

Optional paramter,The Boolean value defaults to $false.
Set it to $true if Dedicated desktop name to be shown for user
Applicable for Dedicated poolgroups

```yaml
Type: System.Boolean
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

### -SupportedDisplayProtocols

Optional paramter and defaut to BLAST

```yaml
Type: System.String
DefaultValue: BLAST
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

