---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSPoolGroup
---

# Set-HCSPoolGroup

## SYNOPSIS

Creates a New PoolGroup with provided parameters in next-gen Org

## SYNTAX

### JsonInput

```
Set-HCSPoolGroup [[-JsonFilePath] <string>] [-PoolGroupId <string>] [-PoolGroupName <string>]
 [-DisplayName <string>] [-Description <string>] [-OrgId <string>] [-EnableSSO <bool>]
 [-PowerManagementType <string>] [-PowerManagementMode <string>] [-AlwaysPoweredOnVMPercent <int>]
 [-LogoffDisconnectedSessions <string>] [-AutomaticLogoffMinutes <int>]
 [-MaximumSessionLifetime <int>] [-IdleSessionTimeout <int>]
 [-EmptyApplicationSessionTimeoutMinutes <int>] [-EmptyApplicationSessionLogoffType <string>]
 [-ConsecutiveSessionAllocationTime <int>] [-ShowMachineName <bool>] [-PreferredClientType <string>]
 [-Scope <string>] [-connectionAffinity <string>] [-PowerOffProtectMins <int>]
 [-DirectConnect <bool>] [-VMMaintenancePolicy <bool>] [-VMMaintenanceType <string>]
 [-VMMaintenanceRecurrence <string>] [-VMMaintenanceRecurrenceDay <string>]
 [-VMMaintenanceTimezone <string>] [-VMMaintenanceScheduledHour <int>]
 [-VMMaintenanceQuiescingVMs <int>] [-VMMaintenanceAction <string>] [<CommonParameters>]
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

Set-HCSPoolGroup -JsonFilePath "C:/temp/update-poolgroup-01.json" -Verbose

# PoolGroup Creation with Mandatory parameters

    Set-HCSPoolGroup -Name P02 -PoolGroupType DESKTOP -PoolType FLOATING -PoolId 675040dxxx645774xxe -PowerManagementType NonOccupancy -AlwaysPoweredOnVMPercent 10 -LogoffDisconnectedSessions AFTER -OrgId f9b98412-658b-45db-a06b-000000000000 -Verbose

# using in pipleline , select Object is mandatory since Get-HCSPoolGroup output json not having poolGroupId paramter rather it has Id , hence we need to explicitly provide
    Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId 666a66a9fa7cdf1fbf6618be|Select-Object @{Name="PoolGroupId";E={$_.Id}},OrgId | Set-HCSPoolGroup -PowerManagementType NonOccupancy -AlwaysPoweredOnVMPercent 10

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

### -ConsecutiveSessionAllocationTime

provide ConsecutiveSessionAllocationTime , default is 10 Seconds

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

### -Description

It's an optional parameter .
provide a description for the pool if necessary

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

### -DirectConnect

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

### -EmptyApplicationSessionLogoffType

provide EmptyApplicationSessionLogoffType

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

### -EmptyApplicationSessionTimeoutMinutes

provide EmptyApplicationSessionTimeoutMinutes

```yaml
Type: System.Int32
DefaultValue: 60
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

### -IdleSessionTimeout

Optional paramter,Provide IdleSessionTimeout for the poolgroup
Default value is set to '10080'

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolGroupId

provide poolGroupID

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
  ValueFromPipelineByPropertyName: true
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PoolGroupName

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

### -PowerOffProtectMins

Optional paramter - Provide the PowerOffProtectMins values - Maximum allowed value is 60 mins
Default value is set to 30 mins.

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

### -PreferredClientType

Optional paramter - Provide the PreferredClientType, allowed values are 'HORIZON_CLIENT', 'BROWSER'
Default value is set to 'HORIZON_CLIENT'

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

### -Scope

Optional paramter - Provide the Scope , allowed values are 'ALL_SITES', 'ONE_SITE'
Default value is set to 'ALL_SITES'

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

### -VMMaintenanceAction

{{ Fill VMMaintenanceAction Description }}

```yaml
Type: System.String
DefaultValue: RESTART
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

### -VMMaintenancePolicy

{{ Fill VMMaintenancePolicy Description }}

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

### -VMMaintenanceQuiescingVMs

{{ Fill VMMaintenanceQuiescingVMs Description }}

```yaml
Type: System.Int32
DefaultValue: 1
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

### -VMMaintenanceRecurrence

{{ Fill VMMaintenanceRecurrence Description }}

```yaml
Type: System.String
DefaultValue: WEEKLY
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

### -VMMaintenanceRecurrenceDay

{{ Fill VMMaintenanceRecurrenceDay Description }}

```yaml
Type: System.String
DefaultValue: Sunday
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

### -VMMaintenanceScheduledHour

{{ Fill VMMaintenanceScheduledHour Description }}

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

### -VMMaintenanceTimezone

{{ Fill VMMaintenanceTimezone Description }}

```yaml
Type: System.String
DefaultValue: UTC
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

### -VMMaintenanceType

{{ Fill VMMaintenanceType Description }}

```yaml
Type: System.String
DefaultValue: SCHEDULED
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

### System.String

{{ Fill in the Description }}

## OUTPUTS

## NOTES

## RELATED LINKS

{{ Fill in the related links here }}

