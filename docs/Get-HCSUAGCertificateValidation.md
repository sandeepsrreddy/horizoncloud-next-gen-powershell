---
document type: cmdlet
external help file: hcs-nextgen-v2-Help.xml
HelpUri: ''
Locale: en-US
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: Get-HCSUAGCertificateValidation
---

# Get-HCSUAGCertificateValidation

## SYNOPSIS

Validates a certificate file (PEM or PFX) for expiration and trust chain.

## SYNTAX

### ByPath (Default)

```
Get-HCSUAGCertificateValidation -Path <string> [-Password <securestring>] [-SkipRevocationCheck]
 [-Offline] [-Detailed] [<CommonParameters>]
```

### ByCert

```
Get-HCSUAGCertificateValidation -Certificate <X509Certificate2> [-Password <securestring>]
 [-SkipRevocationCheck] [-Offline] [-Detailed] [<CommonParameters>]
```

### ByPem

```
Get-HCSUAGCertificateValidation -PemString <string[]> [-Password <securestring>]
 [-SkipRevocationCheck] [-Offline] [-Detailed] [<CommonParameters>]
```

## ALIASES

This cmdlet has the following aliases,
  {{Insert list of aliases}}

## DESCRIPTION

The Get-HCSUAGCertificateValidation function checks the validity of a certificate file, either in PEM or PFX format.

It verifies if the certificate is expired and attempts to build a trust chain to ensure it is trusted.

The function supports options to skip revocation checks, operate in offline mode, and return detailed information.

## EXAMPLES

### EXAMPLE 1

# Validate a PEM certificate file
Get-HCSUAGCertificateValidation -Path "C:\path\to\certificate.pem" -Detailed

### EXAMPLE 2

# Validate a PFX certificate file with password
$securePassword = ConvertTo-SecureString "yourpassword" -AsPlainText -Force
Get-HCSUAGCertificateValidation -Path "C:\path\to\certificate.pfx" -Password $securePassword -Detailed

## PARAMETERS

### -Certificate

{{ Fill Certificate Description }}

```yaml
Type: System.Security.Cryptography.X509Certificates.X509Certificate2
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: ByCert
  Position: Named
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -Detailed

(Switch) If set, the function will return a detailed object with validation results and certificate properties.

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

### -Offline

(Switch) If set, the function will operate in offline mode, avoiding any network checks.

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

### -Password

(Optional) The password for the PFX file, if applicable.
This should be provided as a SecureString.

```yaml
Type: System.Security.SecureString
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

### -Path

The file path to the certificate (PEM or PFX) to be validated.
This parameter is mandatory.

```yaml
Type: System.String
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: ByPath
  Position: Named
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -PemString

{{ Fill PemString Description }}

```yaml
Type: System.String[]
DefaultValue: ''
SupportsWildcards: false
Aliases: []
ParameterSets:
- Name: ByPem
  Position: Named
  IsRequired: true
  ValueFromPipeline: false
  ValueFromPipelineByPropertyName: false
  ValueFromRemainingArguments: false
DontShow: false
AcceptedValues: []
HelpMessage: ''
```

### -SkipRevocationCheck

(Switch) If set, the function will skip revocation checks during the trust chain validation.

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

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable,
-InformationAction, -InformationVariable, -OutBuffer, -OutVariable, -PipelineVariable,
-ProgressAction, -Verbose, -WarningAction, and -WarningVariable. For more information, see
[about_CommonParameters](https://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

## OUTPUTS

## NOTES

The function requires .NET's X509Certificate2 class for certificate handling.
On non-Windows systems, PFX files require the password to be provided as a plain text string.
The function automatically detects revocation-only failures and can fallback to offline mode if necessary.
The function returns either a boolean indicating validity or a detailed object based on the Detailed switch.


## RELATED LINKS

{{ Fill in the related links here }}

