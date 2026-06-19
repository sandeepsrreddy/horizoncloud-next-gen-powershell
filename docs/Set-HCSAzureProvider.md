---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Set-HCSAzureProvider
---

# Set-HCSAzureProvider

## SYNOPSIS

Updates an Azure provider instance in Omnissa Horizon next-gen.

## SYNTAX

### __AllParameterSets

```
Set-HCSAzureProvider [[-OrgId] <string>] [-ProviderInstanceId] <string> [-ApplicationKey] <string>
 [[-ApplicationId] <string>] [[-Name] <string>] [[-ExpirationDate] <string>] [-IgnoreWarnings]
 [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Set-HCSAzureProvider cmdlet updates the Azure App Registration credentials for a provider instance.
Typically used to rotate the ApplicationKey (client secret).
ApplicationId and Name are automatically
retrieved from the existing provider unless explicitly specified.

If -ApplicationId or -Name are provided, they are validated against the current provider values.
A mismatch results in an error and the update is aborted — use -Force to override this check.

## EXAMPLES

### EXAMPLE 1

# Most common - rotate ApplicationKey only
Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz"

### EXAMPLE 2

# Rotate key and set expiration date
Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz" -ExpirationDate "2028-02-27"

### EXAMPLE 3

# Provide ApplicationId for extra safety validation
Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz" -ApplicationId "dcf0ebd2-6f2e-41dc-a6a8-44dfe5309cc7"

### EXAMPLE 4

# Force update even if Name/ApplicationId don't match
Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz" -Name "NewName" -Force

## PARAMETERS

### -ApplicationId

Optional.
The Azure App Registration (client) ID.
If provided, validated against the existing provider value.
Use -Force to skip the validation check.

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

### -ApplicationKey

The new Azure App Registration client secret (mandatory).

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

### -ExpirationDate

Optional.
The expiration date for the new application key (format: YYYY-MM-DD).
If omitted, the existing expiration date from the provider is used.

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

### -Force

When specified, skips the ApplicationId and Name validation against the current provider values.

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

### -IgnoreWarnings

When specified, the API call is made with ignore_warnings=true.
Default: false.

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

### -Name

Optional.
The provider name.
If provided, validated against the existing provider value.
Use -Force to skip the validation check.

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

The long OrgId of the organization.
If omitted, the value is derived from the current access token.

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

### -ProviderInstanceId

The ID of the Azure provider instance to update.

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

