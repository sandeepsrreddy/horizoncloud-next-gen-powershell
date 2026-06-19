---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAccessToken
---

# Get-HCSAccessToken

## SYNOPSIS

Generates the Access Token

## SYNTAX

### __AllParameterSets

```
Get-HCSAccessToken [-refreshToken] <string> [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Generates an access token required to authenticate and run Omnissa Cloud Services next-gen APIs. The refresh token is obtained from the Omnissa Cloud Services Console at https://connect.omnissa.com/ under My Account --> API Tokens. This token must be securely stored and used for all subsequent API calls in the PowerShell session.

## EXAMPLES

### EXAMPLE 1

# Generate access token from refresh token stored in environment variable
Get-HCSAccessToken -RefreshToken $env:HCSRefreshToken

### EXAMPLE 2

# Generate access token and store in variable for use in subsequent API calls
$token = Get-HCSAccessToken -RefreshToken "your-refresh-token-here"
$env:HCSAccessToken = $token

## PARAMETERS

### -refreshToken

Copy refresh token previously generated from Cloud Services Console - https://connect.omnissa.com/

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

