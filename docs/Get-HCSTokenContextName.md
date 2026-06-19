---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSTokenContextName
---

# Get-HCSTokenContextName

## SYNOPSIS

Extracts the context_name from the HCSAccessToken.

## SYNTAX

### __AllParameterSets

```
Get-HCSTokenContextName [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

Decodes the JWT token stored in the HCSAccessToken environment variable and extracts the context_name claim. This is useful for verifying the organization context associated with the current access token. The context name identifies which organization the token is authenticated for.

## EXAMPLES

### EXAMPLE 1

# Extract and display the context name from the current token
Get-HCSTokenContextName

### EXAMPLE 2

# Store the context name in a variable for validation
$contextName = Get-HCSTokenContextName
Write-Host "Current organization context: $contextName"

## PARAMETERS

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

