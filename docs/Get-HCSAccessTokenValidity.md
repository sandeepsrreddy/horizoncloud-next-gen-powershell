---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSAccessTokenValidity
---

# Get-HCSAccessTokenValidity

## SYNOPSIS

Checks the validity of the HCSAccessToken.

## SYNTAX

### __AllParameterSets

```
Get-HCSAccessTokenValidity [-Token] <string> [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Verifies the validity and retrieves detailed information about an HCSAccessToken including expiration status and claims. This cmdlet helps ensure your access token is still active before executing API calls. It returns token metadata and expiration timestamps to help manage token lifecycle.

## EXAMPLES

### EXAMPLE 1

# Check the validity of stored access token
Get-HCSAccessTokenValidity -Token $env:HCSAccessToken

### EXAMPLE 2

# Store token validity result and check if token is expired
$tokenInfo = Get-HCSAccessTokenValidity -Token $env:HCSAccessToken
if ($tokenInfo.isExpired -eq $true) { Write-Host "Token has expired - please refresh" }

## PARAMETERS

### -Token

You should copy the token generated from the Get-HCSAccessToken cmdlet, which is typically saved in the variable $env:HCSAccessToken.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: (All)
  Position: 0
  IsRequired: true
  ValueFromPipeline: true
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

