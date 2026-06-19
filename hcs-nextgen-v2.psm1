# Enable strict mode for best practices
Set-StrictMode -Version Latest

# --- Access Token related ---
function Get-HCSAccessToken {
    <#
        .NOTES
        .SYNOPSIS
            Generates the Access Token 
        .DESCRIPTION
            Generates Access token to run Cloud Service next-gen APIs, which can be generated from Omnissa Cloud Services Console(https://connect.omnissa.com/) My Account --> API Tokens
        .PARAMETER RefreshToken
            Copy refresh token previously generated from Cloud Services Console - https://connect.omnissa.com/
        .EXAMPLE
            Get-HCSAccessToken -RefreshToken $refreshToken
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [String]$refreshToken
    )

    $body = @{
        refresh_token = $refreshToken
        grant_type    = 'refresh_token'
    }

    try {
        $results = Invoke-RestMethod -Uri "https://connect.omnissa.com/csp/gateway/am/api/auth/api-tokens/authorize" -Method POST -Body $body -ContentType "application/x-www-form-urlencoded"

        # Extract and store the access token
        $env:HCSAccessToken = $results.access_token

        $timeNow = Get-Date
        Write-Host "AccessToken generated successfully at $timeNow and saved to `$env:HCSAccessToken"
        Write-Host -ForegroundColor Yellow "AccessToken will expire in 30 minutes. Please re-run the command if expired."
    }
    catch {
        Write-Host -ForegroundColor Red "Failed to retrieve Cloud Service Access Token. Error: $($_.Exception.Message)"
    }
}

function Get-HCSAccessTokenValidity {
    <#
        .NOTES
        .SYNOPSIS  
            Checks the validity of the HCSAccessToken.  
        .DESCRIPTION  
            This command provides detailed information regarding the validity of the HCSAccessToken.  
        .PARAMETER token  
            You should copy the token generated from the Get-HCSAccessToken cmdlet, which is typically saved in the variable $env:HCSAccessToken.  
        .EXAMPLE  
            Get-HCSAccessTokenValidity -Token "$env:HCSAccessToken"
    #>
    [cmdletbinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, Position = 0)]
        [string]$Token
    )
    #$token="$env:HCSAccessToken"
    if (!$token.Contains(".") -or !$token.StartsWith("eyJ")) { 
        Write-Error "Invalid token" -ErrorAction Stop 
    }

    # Token formatting
    foreach ($i in 0..1) {
        $data = $token.Split('.')[$i].Replace('-', '+').Replace('_', '/')
        switch ($data.Length % 4) {
            0 { break }
            2 { $data += '==' }
            3 { $data += '=' }
        }
    }

    $decodedToken = [System.Text.Encoding]::UTF8.GetString([convert]::FromBase64String($data)) | ConvertFrom-Json 

    # Convert Expiry time using epoch time
    $epochTime = (Get-Date -Year 1970 -Month 1 -Day 1 -hour 0 -Minute 0 -Second 0 -Millisecond 0)
    $timeZone = Get-TimeZone
    $tokenExpInUtc = $epochTime.AddSeconds($decodedToken.exp)
    $offset = $timeZone.GetUtcOffset($(Get-Date)).TotalMinutes 
    $expInUtc = $tokenExpInUtc.AddMinutes($offset)    
    $timeToExpire = $expInUtc - (Get-Date)
    # Print only below values in output
    $dataObj = New-Object -TypeName PSObject 
    $dataObj | Add-Member -Type NoteProperty -Name "expiryDateTime" -Value $expInUtc
    $dataObj | Add-Member -Type NoteProperty -Name "timeToExpiry" -Value $timeToExpire

    return $dataObj
}

function Get-HCSTokenContextName {
    <#
        .NOTES
        .SYNOPSIS
            Extracts the context_name from the HCSAccessToken.
        .DESCRIPTION
            This function decodes the JWT stored in the HCSAccessToken environment variable
            and retrieves the context_name.
    #>
    [CmdletBinding()]
    param()

    if (-not $env:HCSAccessToken) {
        Write-Verbose "Get-HCSTokenContextName: No token found in $env:HCSAccessToken"
        return $null
    }

    $token = $env:HCSAccessToken
    if (!$token.Contains(".") -or !$token.StartsWith("eyJ")) {
        Write-Verbose "Get-HCSTokenContextName: Token does not look like a JWT"
        return $null
    }

    try {
        $payload = $token.Split('.')[1]
        $data = $payload.Replace('-', '+').Replace('_', '/')
        switch ($data.Length % 4) {
            0 { }
            2 { $data += '==' }
            3 { $data += '=' }
        }
        $decoded = [System.Text.Encoding]::UTF8.GetString([convert]::FromBase64String($data)) | ConvertFrom-Json
        if ($decoded.PSObject.Properties.Name -contains 'context_name') {
            return $decoded.context_name
        }
        elseif ($decoded.PSObject.Properties.Name -contains 'orgId') {
            return $decoded.orgId
        }
        else {
            Write-Verbose "Get-HCSTokenContextName: context_name not present in token payload"
            return $null
        }
    }
    catch {
        Write-Verbose "Get-HCSTokenContextName: Failed to decode token: $($_.Exception.Message)"
        return $null
    }
}

# --- Provider related ---

function Get-HCSProvider {
    <#
    .SYNOPSIS
        Gets the Horizon next-gen provider details 
    .DESCRIPTION
        Get-HCSProvider cmdlet retrieves all the providers configured in the organization.
        A capacity provider is the supported hypervisors and cloud platforms that provide the necessary 
        resource capacity to provision and deliver desktops and applications to end-users.
    .PARAMETER OrgId
        Long organization ID. If omitted the value is derived from the current access token.
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId 
        and input it into this parameter.
    .PARAMETER ReportedStatus
        When set to $true, retrieves the current health status details of the provider. 
        Accepts a boolean value of $true or $false. Default: $false.
    .PARAMETER ProviderInstanceId
        Optional. Provide the ProviderInstanceId to get specific provider details instead of listing all providers.
    .EXAMPLE
        # Get all providers for the organization
        Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000

    .EXAMPLE
        # Get all providers with health status details
        Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ReportedStatus $true

    .EXAMPLE
        # Get specific provider details by ProviderInstanceId
        Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId 66eacc4e2e61330d52254409

    .EXAMPLE
        # Get each provider health details
        Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ReportedStatus $true | `
            Select Name,Id,@{N="Status";E={if($_.healthStatusDetails){$_.healthStatusDetails.providerInstanceHealthStatus}else{"NotInUse"}}}

    .EXAMPLE
        # Get subscription, application ID and region details
        Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 | `
            Select Name,Id, `
                @{N="SubscriptionId";E={$_.providerDetails.data.subscriptionId}}, `
                @{N="DirectoryId";E={$_.providerDetails.data.directoryId}}, `
                @{N="ApplicationId";E={$_.providerDetails.data.applicationId}}, `
                @{N="Region";E={$_.providerDetails.data.region}} | ft -AutoSize

    .EXAMPLE
        # Get health and datacenter details
        Get-HCSProvider -OrgId f9b98412-658b-45db-a06b-000000000000 -ReportedStatus $true | `
            Select Name,Id, `
                @{N="Status";E={if($_.healthStatusDetails){$_.healthStatusDetails.providerInstanceHealthStatus}else{"NotInUse"}}}, `
                @{N="HDC Name";E={$_.hdc.name}}, `
                @{N="HDC Url";E={$_.hdc.url}}, `
                @{N="HDC vmHub Url";E={$_.hdc.vmHubURL}}, `
                @{N="HDC vmHub Name";E={$_.hdc.vmHub.name}} | ft -AutoSize
    #>
    [CmdletBinding(DefaultParameterSetName = 'orgId')]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$reportedStatus,
        [String]$ProviderInstanceId

    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"
    
    # Base URL for the API Call
    #if ($PSBoundParameters.ContainsKey('OrgId') -and !$PSBoundParameters.ContainsKey('ProviderId')){
    #    $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/providers/$Environment/instances?OrgId=$OrgId&size=200&sort=asc"
    #}
    #elseif($PSBoundParameters.ContainsKey('OrgId') -and $PSBoundParameters.ContainsKey('ProviderId')){
    #    $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/providers/$Environment/instances?OrgId=$OrgId&size=200&sort=asc"
    #}

    # If orgId not provided, try to extract from token context_name
    if (-not $orgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $orgId = $tokenOrg
            Write-Verbose "orgId set to: $orgId"
        }
    }
    elseif ($orgId) {
        Write-Verbose "Using provided orgId: $orgId"
    }
    else {
        Write-Host -ForegroundColor Red "orgId not provided and could not be derived from token. Provide -orgId"
        return
    }


    $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v3/providers/instances?org_id=$orgId&size=200&sort=asc"


    # Append Parameters Based on reportedStatus
    if ($reportedStatus -eq $true -and !$ProviderInstanceId) {
        $baseUrl += "&include_health_details=true"
    }
    else {
        $baseUrl += "&include_health_details=false"
    }

    if (!$reportedStatus -and $ProviderInstanceId) {
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v3/providers/instances/$ProviderInstanceId" + "?include_health_details=true&org_id=$orgId"
    }
    elseif (!$reportedStatus -and !$ProviderInstanceId) {
        # no-op: keep default list URL
        Write-Verbose "No reportedStatus or ProviderInstanceId provided - using default list URL"
    }
    elseif ($reportedStatus -and $ProviderInstanceId) {
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v3/providers/instances/$ProviderInstanceId" + "?include_health_details=true&org_id=$orgId"
    }
    else {
        # no-op: keep default list URL
        Write-Verbose "No reportedStatus or ProviderInstanceId provided - using default URL"
    }
    Write-Verbose "Using URL: $baseUrl"
    write-Verbose $baseUrl

    # Perform API Call
    try {
        $response = (Invoke-RestMethod -Uri $baseUrl -Method Get -Headers $headers -ErrorAction Stop)
        write-Verbose $response
        if ($response.psobject.properties | Where-Object { $_.Name -eq "content" }) {
            return $response.content
        }
        else {
            return $response
        }
        
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSProvider: Error retrieving Provider details with given search parameters"
        Write-Host ($_ | Out-String)
    }
}

function New-HCSAzureProvider {
    <#
    .SYNOPSIS
        Creates a new provider instance for an organization.
    .DESCRIPTION
        Posts provider instance configuration to the next-gen API using app registration details.
    .PARAMETER Name
        Friendly name for the provider instance (example: "Provider-WestUS2").
    .PARAMETER orgId
        Long OrgId of the organization to which the provider instance will belong.
    .PARAMETER providerLabel
        Provider label (default: "azure"). Used to identify the provider type.
    .PARAMETER subscriptionId
        Azure subscription id for the application registration.
    .PARAMETER directoryId
        Azure directory (tenant) id for the application registration.
    .PARAMETER applicationId
        Azure application (client) id for the app registration.
    .PARAMETER applicationKey
        Application client secret. Must be supplied as a SecureString (for example using `Read-Host -AsSecureString`).
    .PARAMETER region
        Azure region (example: "westus2").
    .PARAMETER environment
        Environment name (example: "AZURE").
    .PARAMETER expirationDate
        Expiration date for the credentials in `YYYY-MM-DD` format (validated).
    .PARAMETER resourceTags
        Optional hashtable of resource tags to attach to the provider resources.
    .PARAMETER inheritTags
        Optional boolean (default `$true`) indicating whether resources should inherit tags from the provider.
    .EXAMPLE
        $secret = Read-Host -Prompt "App secret" -AsSecureString
        New-HCSAzureProvider -Name "Provider-WestUS2" -orgId "959-46aa-85ef-b6" -subscriptionId "5f2914-c06a374" -directoryId "dd4-aa25-3eef54" -applicationId "bec6-a91c-3dbfc" -applicationKey $secret -region "westus2" -environment "AZURE" -expirationDate "2026-12-18"
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Name,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$orgId,
        [Parameter(Mandatory=$false)][string]$providerLabel = "azure",
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$subscriptionId,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$directoryId,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$applicationId,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][SecureString]$applicationKey,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$region,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$environment = "AZURE",
        [Parameter(Mandatory=$true)][ValidateScript({ $_ -match '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' })][string]$expirationDate,
        [Parameter(Mandatory=$false)][hashtable]$resourceTags = @{},
        [Parameter(Mandatory=$false)][bool]$inheritTags = $true
    )

    # Check token
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # Ensure providerLabel is lowercase
    if ($providerLabel) { $providerLabel = $providerLabel.ToLower() }

    # Validate region against supported regions
    try {
        $supportedRegions = Get-HCSAzureRegions
    }
    catch {
        $supportedRegions = $null
    }

    if (-not $supportedRegions) {
        Write-Host -ForegroundColor Red "New-HCSAzureProvider: Unable to retrieve supported Azure regions to validate '$region'"
        return
    }

    $regionFound = $supportedRegions | Where-Object { $_.name -ieq $region }
    if (-not $regionFound) {
        Write-Host -ForegroundColor Red "New-HCSAzureProvider: Region '$region' is not supported or not found in Get-HCSAzureRegions"
        return
    }
    write-verbose "Region '$region' is valid"
    # Validate expirationDate is in the future
    $expDate = [DateTime]::ParseExact($expirationDate, 'yyyy-MM-dd', $null)
    if ($expDate -le (Get-Date)) {
        Write-Host -ForegroundColor Red "New-HCSAzureProvider: Expiration date '$expirationDate' is not in the future"
        return
    }
    write-verbose "Expiration date '$expirationDate' is valid"

    

    # Convert SecureString to plain text for payload (do not log this)
    if (-not ($applicationKey -is [System.Security.SecureString])) {
        Throw "New-HCSAzureProvider: 'applicationKey' must be a SecureString. Use Read-Host -AsSecureString or ConvertTo-SecureString -AsPlainText -Force to build one."
    }

    try {
        $plainAppKey = (New-Object System.Net.NetworkCredential('', $applicationKey)).Password
    }
    catch {
        Throw "New-HCSAzureProvider: Failed to convert SecureString to plain text: $($_.Exception.Message)"
    }

    function Mask-Secret {
        param([string]$s)
        if (-not $s) { return $s }
        $len = $s.Length
        if ($len -le 2) { return ('*' * $len) }
        return ($s.Substring(0,1) + ('*' * ($len - 2)) + $s.Substring($len - 1,1))
    }

    $payload = @{
        name = $Name
        providerDetails = @{
            method = 'ByAppRegistration'
            data = @{
                subscriptionId = $subscriptionId
                directoryId    = $directoryId
                applicationId  = $applicationId
                applicationKey = $plainAppKey
                region         = $region
                environment    = $environment
                expirationDate = $expirationDate
            }
        }
        providerLabel = $providerLabel
        orgId = $orgId
        resourceTags = $resourceTags
        inheritTags = $inheritTags
    }

    $payloadJson = $payload | ConvertTo-Json -Depth 10

    # Mask the applicationKey for verbose logging
    try {
        $maskedKey = Mask-Secret $plainAppKey
        $payloadMaskedObj = $payload | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        if ($payloadMaskedObj.providerDetails -and $payloadMaskedObj.providerDetails.data) {
            $payloadMaskedObj.providerDetails.data.applicationKey = $maskedKey
        }
        $payloadMaskedJson = $payloadMaskedObj | ConvertTo-Json -Depth 10
        Write-Verbose "New-HCSAzureProvider Payload: $payloadMaskedJson"
    }
    catch {
        Write-Verbose "New-HCSAzureProvider: (failed to build masked payload for logging)"
    }

    $url = 'https://cloud-sg.horizon.omnissa.com/admin/v3/providers/instances?ignore_warnings=false'

    $headers = @{ 'Authorization' = "Bearer $env:HCSAccessToken"; 'Content-Type' = 'application/json'; 'Accept' = 'application/json' }

    try {
        $response = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $payloadJson -ErrorAction Stop
        if ($response.psobject.properties | Where-Object { $_.Name -eq 'content' }) { return $response.content }
        return $response
    }
    catch {
        Write-Host -ForegroundColor Red "New-HCSAzureProvider: Failed to create provider instance"
        Write-Host ($_ | Out-String)
        Write-Verbose "Request URL: $url"
        return
    }
}

function Set-HCSAzureProvider {
    <#
    .SYNOPSIS
        Updates an Azure provider instance in Omnissa Horizon next-gen.
    .DESCRIPTION
        The Set-HCSAzureProvider cmdlet updates the Azure App Registration credentials for a provider instance.
        Typically used to rotate the ApplicationKey (client secret). ApplicationId and Name are automatically
        retrieved from the existing provider unless explicitly specified.

        If -ApplicationId or -Name are provided, they are validated against the current provider values.
        A mismatch results in an error and the update is aborted — use -Force to override this check.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER ProviderInstanceId
        The ID of the Azure provider instance to update.
    .PARAMETER ApplicationKey
        The new Azure App Registration client secret (mandatory).
    .PARAMETER ApplicationId
        Optional. The Azure App Registration (client) ID. If provided, validated against the existing provider value.
        Use -Force to skip the validation check.
    .PARAMETER Name
        Optional. The provider name. If provided, validated against the existing provider value.
        Use -Force to skip the validation check.
    .PARAMETER ExpirationDate
        Optional. The expiration date for the new application key (format: YYYY-MM-DD).
        If omitted, the existing expiration date from the provider is used.
    .PARAMETER IgnoreWarnings
        When specified, the API call is made with ignore_warnings=true. Default: false.
    .PARAMETER Force
        When specified, skips the ApplicationId and Name validation against the current provider values.
    .EXAMPLE
        # Most common - rotate ApplicationKey only
        Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz"
    .EXAMPLE
        # Rotate key and set expiration date
        Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz" -ExpirationDate "2028-02-27"
    .EXAMPLE
        # Provide ApplicationId for extra safety validation
        Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz" -ApplicationId "dcf0ebd2-6f2e-41dc-a6a8-44dfe5309cc7"
    .EXAMPLE
        # Force update even if Name/ApplicationId don't match
        Set-HCSAzureProvider -ProviderInstanceId "66eacc4e2e61330d52254409" -ApplicationKey "NewSecret~xyz" -Name "NewName" -Force
    #>
    [CmdletBinding(SupportsShouldProcess)]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$ProviderInstanceId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$ApplicationKey,

        [Parameter(Mandatory = $false)]
        [String]$ApplicationId,

        [Parameter(Mandatory = $false)]
        [String]$Name,

        [Parameter(Mandatory = $false)]
        [String]$ExpirationDate,

        [Parameter(Mandatory = $false)]
        [Switch]$IgnoreWarnings,

        [Parameter(Mandatory = $false)]
        [Switch]$Force
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Retrieve current provider details
    Write-Verbose "Retrieving current provider details for ProviderInstanceId: $ProviderInstanceId"
    $provider = Get-HCSProvider -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId

    if (-not $provider) {
        Write-Host -ForegroundColor Red "Set-HCSAzureProvider: Could not retrieve provider '$ProviderInstanceId'. Please verify the ProviderInstanceId and OrgId."
        return
    }

    $currentName          = $provider.name
    $currentApplicationId = $provider.providerDetails.data.applicationId
    $currentExpiration    = $provider.providerDetails.data.expirationDate
    $currentResourceTags  = if ($provider.resourceTags) { $provider.resourceTags } else { @{} }
    $currentInheritTags   = if ($null -ne $provider.inheritTags) { $provider.inheritTags } else { $true }

    Write-Verbose "Current Name: $currentName"
    Write-Verbose "Current ApplicationId: $currentApplicationId"
    Write-Verbose "Current ExpirationDate: $currentExpiration"

    # Validate -ApplicationId if provided
    if ($PSBoundParameters.ContainsKey('ApplicationId')) {
        if ($ApplicationId -ne $currentApplicationId) {
            if ($Force) {
                Write-Host -ForegroundColor Yellow "Set-HCSAzureProvider: -Force specified — proceeding with provided ApplicationId '$ApplicationId' (current: '$currentApplicationId')"
            }
            else {
                Write-Host -ForegroundColor Red "Set-HCSAzureProvider: Provided -ApplicationId '$ApplicationId' does not match the current provider value '$currentApplicationId'."
                Write-Host -ForegroundColor Yellow "Use -Force to override this check."
                return
            }
        }
        else {
            Write-Verbose "ApplicationId matches current provider value — OK"
        }
    }
    else {
        # Use existing value
        $ApplicationId = $currentApplicationId
    }

    # Validate -Name if provided
    if ($PSBoundParameters.ContainsKey('Name')) {
        if ($Name -ne $currentName) {
            if ($Force) {
                Write-Host -ForegroundColor Yellow "Set-HCSAzureProvider: -Force specified — proceeding with provided Name '$Name' (current: '$currentName')"
            }
            else {
                Write-Host -ForegroundColor Red "Set-HCSAzureProvider: Provided -Name '$Name' does not match the current provider name '$currentName'."
                Write-Host -ForegroundColor Yellow "Use -Force to override this check."
                return
            }
        }
        else {
            Write-Verbose "Name matches current provider value — OK"
        }
    }
    else {
        # Use existing value
        $Name = $currentName
    }

    # Build providerDetails.data — only include expirationDate if explicitly specified
    $providerData = @{
        applicationId  = $ApplicationId
        applicationKey = $ApplicationKey
    }
    if ($PSBoundParameters.ContainsKey('ExpirationDate')) {
        $providerData['expirationDate'] = $ExpirationDate
    }

    # Build request body
    $bodyObj = @{
        name            = $Name
        providerDetails = @{
            data = $providerData
        }
        resourceTags = $currentResourceTags
        inheritTags  = $currentInheritTags
    }
    $body = $bodyObj | ConvertTo-Json -Depth 10
    Write-Verbose "Payload: $body"

    try {
        $ignoreWarningsValue = if ($IgnoreWarnings) { 'true' } else { 'false' }
        $url = "https://cloud-sg.horizon.omnissa.com/admin/v3/providers/instances/$ProviderInstanceId" + "?ignore_warnings=$ignoreWarningsValue"
        Write-Verbose "PATCH URL: $url"

        if ($PSCmdlet.ShouldProcess($ProviderInstanceId, "Update Azure provider ApplicationKey")) {
            $response = Invoke-RestMethod -Uri $url -Method PATCH -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
            Write-Host -ForegroundColor Green "Set-HCSAzureProvider: Successfully updated provider '$ProviderInstanceId' (Name: $Name)"
            return $response
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Set-HCSAzureProvider: Unable to update provider '$ProviderInstanceId'"
        $string_err = $_ | Out-String
        Write-Host $string_err
        return
    }
}

function Get-HCSAzureRegions {
    <#
    .SYNOPSIS
        Retrieves Azure regions that support availability zones.
    .DESCRIPTION
        Queries the service for Azure regions with AZ support. No parameters required.
    .EXAMPLE
        Get-HCSAzureRegions
    #>
    [CmdletBinding()]
    param()

    $headers = @{ 'Authorization' = "Bearer $env:HCSAccessToken"; 'Accept' = '*/*' }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    $url = 'https://cloud-sg.horizon.omnissa.com/admin/v2/providers/azure/environments/AZURE/regions-with-az-support'

    try {
        $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        if ($response.psobject.properties | Where-Object { $_.Name -eq 'content' }) { return $response.content }
        return $response
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAzureRegions: Failed to retrieve regions"
        Write-Host ($_ | Out-String)
        Write-Verbose "Request URL: $url"
        return
    }
}

function Remove-HCSAzureProvider {
    <#
    .SYNOPSIS
        Deletes an Azure provider instance.
    .DESCRIPTION
        Permanently deletes a provider instance and associated image copies.
        Prompts for confirmation unless `-Force` is supplied.
    .PARAMETER ProviderInstanceId
        The provider instance id to delete.
    .PARAMETER Force
        Skip confirmation prompt and delete immediately.
    .EXAMPLE
        Remove-HCSAzureProvider -ProviderInstanceId 6450... -Verbose
        Remove-HCSAzureProvider -ProviderInstanceId 6450... -Force
    #>
    [CmdletBinding(SupportsShouldProcess=$false)]
    param(
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ProviderInstanceId,
        [Parameter(Mandatory=$false)][switch]$Force
    )

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    $url = "https://cloud-sg.horizon.omnissa.com/admin/v3/providers/instances/$ProviderInstanceId"

    if (-not $Force) {
        $confirm = Read-Host "Are you sure you want to permanently delete provider instance '$ProviderInstanceId' and associated Image copies ? (yes/no)"
        if ($confirm -notin @('yes','y')) {
            Write-Host "Aborted provider deletion for $ProviderInstanceId"
            return
        }
    }

    $headers = @{ 'Authorization' = "Bearer $env:HCSAccessToken"; 'Accept' = 'application/json' }

    # Prevent deletion if provider is associated with an Edge
    try {
        $provider = Get-HCSProvider -ProviderInstanceId $ProviderInstanceId -ErrorAction Stop
        write-verbose "Remove-HCSAzureProvider: Fetched provider details for $ProviderInstanceId"
    }
    catch {
        $provider = $null
        Write-Verbose "Remove-HCSAzureProvider: Unable to fetch provider details for $ProviderInstanceId - assuming it does not exist"
    }

    if ($provider) {
        $edgeId = $null
        Write-Verbose "Remove-HCSAzureProvider: Checking if provider $ProviderInstanceId is associated with an Edge Deployment"
        if ($provider.PSObject.Properties.Name -contains 'edgeDeploymentId') {
            $edgeId = $provider.edgeDeploymentId
            Write-Verbose "Remove-HCSAzureProvider: Found edgeDeploymentId property in provider - $edgeId"
        }
        elseif ($provider.providerDetails -and $provider.providerDetails.data -and $provider.providerDetails.data.edgeDeploymentId) {
            $edgeId = $provider.providerDetails.data.edgeDeploymentId
            Write-Verbose "Remove-HCSAzureProvider: Found edgeDeploymentId in providerDetails data - $edgeId"
        }

        if ($edgeId) {
            Write-Host -ForegroundColor Red "Remove-HCSAzureProvider: Provider instance '$ProviderInstanceId' is associated with Edge Deployment '$edgeId'. Deletion is not allowed while associated with an edge."
            return
        }
    }

    Write-Verbose "Remove-HCSAzureProvider: Proceeding to delete provider instance $ProviderInstanceId"

    try {
        $resp = Invoke-RestMethod -Uri $url -Method Delete -Headers $headers -ErrorAction Stop
        Write-Verbose "Remove-HCSAzureProvider: Provider instance $ProviderInstanceId deleted successfully"
        return $resp
    }
    catch {
        $err = $_.Exception
        $status = $null
        if ($err -and $err.Response) {
            try { $status = $err.Response.StatusCode } catch {}
            try {
                $reader = New-Object System.IO.StreamReader($err.Response.GetResponseStream())
                $body = $reader.ReadToEnd()
            }
            catch {
                $body = $null
            }

            if ([string]::IsNullOrWhiteSpace($body)) {
                Write-Error ("Remove-HCSAzureProvider: Failed to delete provider '{0}': HTTP {1} - {2}. No response body returned." -f $ProviderInstanceId, $status, $err.Message)
            }
            else {
                try {
                    $bodyParsed = $body | ConvertFrom-Json
                    $respText = $bodyParsed | ConvertTo-Json -Depth 10
                    Write-Error ("Remove-HCSAzureProvider: Failed to delete provider '{0}': HTTP {1} - {2}`nResponse: {3}" -f $ProviderInstanceId, $status, $err.Message, $respText)
                }
                catch {
                    Write-Error ("Remove-HCSAzureProvider: Failed to delete provider '{0}': HTTP {1} - {2}`nResponse body:`n{3}" -f $ProviderInstanceId, $status, $err.Message, $body)
                }
            }
        }
        else {
            Write-Error ("Remove-HCSAzureProvider: Failed to delete provider '{0}': {1}" -f $ProviderInstanceId, $err.Message)
            Write-Error ($err | Format-List -Force | Out-String)
        }
    }
}

# --- Active Directory related ---

function Get-HCSAD {
    <#
        .SYNOPSIS
            Gets the Active Directory details.
        .DESCRIPTION
            Retrieves information about the Active Directory configured with next-gen.
            Provides additional details about the Active Directory, Bind accounts, Join account, and its current status when using the reportedStatus parameter.
        .PARAMETER orgId
            The long orgId of the organization. Input this value to filter results by organization.
        .PARAMETER reportedStatus
            Boolean to indicate if the expanded Active Directory status should be reported. Defaults to $true.
        .EXAMPLE
            Get-HCSAD
        .EXAMPLE
            Get-HCSAD -orgId f9b98412-658b-45db-a06b-000000000000
        .EXAMPLE
            Get-HCSAD -orgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true 
        .EXAMPLE
            # Get the current status of multiple Active Directory Domains

                $ADStatus=(Get-HCSAD -orgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true).reportedStatus
                $ADStatus

                $ADStatus."6450eb6b5d91f6xxxxxx"
        
    
     #>
    [CmdletBinding()]
    param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$orgId,
 
        [Parameter(Mandatory = $false)]
        [bool]$reportedStatus = $true,

        [Parameter(Mandatory = $false)]
        [switch]$Status
    )
 
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }
 
    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($orgId) {
        Write-Verbose "Using provided orgId: $orgId"
    }
    else {
        Write-Host -ForegroundColor Red "orgId not provided and could not be derived from token. Provide -orgId"
        return
    }

 
    # Build base URL
    $urlBase = "https://cloud-sg.horizon.omnissa.com/admin/v2/active-directories"
 
    # Add query parameters based on input
    $queryParams = @{}
    if ($orgId) {
        $queryParams['org_id'] = $orgId
    }
    if ($reportedStatus) {
        $queryParams['expanded'] = 'true'
    }
    else {
        $queryParams['expanded'] = 'false'
    }
    $queryParams['size'] = 200
    $queryParams['sort'] = 'asc'
 
    # Construct the URL with query parameters
    $uri = "$urlBase" + "?" + (($queryParams.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "&")
    Write-Verbose " URL - $uri "

    # Invoke REST API and return results
    try {
        $response = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers -ErrorAction Stop
        $initial_data = $response.content
        write-verbose "$initial_data"

        if($Status){
            $data_reported = $initial_data.reportedStatus
            write-verbose "$data_reported"
            # convert reportedStatus to an array of values (handles hashtable or PSCustomObject)
            if ($data_reported -is [System.Collections.IDictionary]) {
                $data_reported_array = @($data_reported.GetEnumerator() | ForEach-Object { $_.Value } | Where-Object { $_ -ne $null })
            }
            else {
                $data_reported_array = @($data_reported.PSObject.Properties | ForEach-Object { $_.Value } | Where-Object { $_ -ne $null })
            }
            write-verbose ($data_reported_array | Out-String)
            # If Status is provided, filter the results based on the Status
            $filteredData = @(foreach ($data in $data_reported_array) {
                
                    # Create a custom object for each Active Directory with selected properties
                    [PSCustomObject]@{
                        EdgeName = $data.edgeDeploymentName
                        Diagnostics_Status = $data.activeDirectoryHealthStatus
                        Diagnostics_Message = $data.message
                        Diagnostics_Status_Code = $data.status
                        AD_Forest=  $data.dnsForest
                    }        
            })
            return $filteredData | Format-Table * -AutoSize
        }
        else {
            # Return all Active Directory details
            return $initial_data
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAD: Unable to retrieve Active Directory details for OrgId $OrgId"
        Write-Host -ForegroundColor Red ($_ | Out-String)
        if ($PSBoundParameters.ContainsKey('orgId')) {
            Write-Verbose "Request URL: $uri"
        }
    }
}

function Get-HCSSSOConfig {
    <#
    .SYNOPSIS
        Retrieves SSO Configuration details of a specific org
    .DESCRIPTION
        Retrieves SSO Configurations created & configured in next-gen for a given OrgId.
    .PARAMETER OrgId
        Long OrgId of the organization (required).
    .EXAMPLE
        Get-HCSSSOConfig -OrgId f9b98412-658b-45db-a06b-000000000000
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$OrgId
    )

    if (-not $OrgId) {
        Write-Host -ForegroundColor Red "OrgId is required."
        return
    }

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }

    # Token validity check
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    $url = "https://cloud-sg.horizon.omnissa.com/admin/v1/sso-configurations?size=100&page=0&expanded=true&org_id=$OrgId"

    try {
        $resp = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        if ($resp.PSObject.Properties.Name -contains "content") {
            return $resp.content
        } else {
            return $resp
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSSSOConfig: Error retrieving SSO Configuration details. Please check the OrgId."
        Write-Host
    }
}

# --- Horizon Edge related ---

function Get-HCSEdge {
    <#  
        .SYNOPSIS  
            Retrieves Edge details for the specified OrgId.  
        .DESCRIPTION  
            This cmdlet fetches information about the edges deployed in a next-gen environment.  
            It may also provide additional insights regarding edge properties and their current status based on the `reportedStatus` parameter.
            When the orgId isn't mentioned , accesstoken orgId will be considered to provide the information
        .PARAMETER OrgId  
            The long OrgId for the organization. Please copy and input the OrgId into this parameter.  
        .PARAMETER reportedStatus  
            A Boolean value. When set to $true, it retrieves the current status of the Edge.
            ReportedStatus details will not be shown when Get-HCSEdge is called with - EdgeDeploymentId  parameter.
        .PARAMETER EdgeDeploymentId  
            The unique identifier for the Edge deployment.
        .PARAMETER DeviceStatus  
            When specified, returns a summary of the Edge Module Status in a table format.
            This switch is only supported when -EdgeDeploymentId is NOT provided.
        .PARAMETER SSOStatus  
            When specified, returns a summary of the Edge SSO Status in a table format.
            This switch is only supported when -EdgeDeploymentId is NOT provided.
        .PARAMETER OverallStatus
            When specified, returns a summary of the Edge Overall Status in a table format.
            This switch is will not provided CloudConnectivity details when  -EdgeDeploymentId is specified.
        .PARAMETER Summary
            When specified, returns a detailed property-by-property summary for each Edge including deployment type, networking, proxy, and resource tag details.
            Supports -ExportFriendly for CSV export. Compatible with -EdgeDeploymentId.
        .PARAMETER ExportFriendly
            When used with DeviceStatus, SSOStatus, OverallStatus, or Summary, returns objects suitable for CSV export instead of formatted table output.
        .EXAMPLE
            Get-HCSEdge
        .EXAMPLE
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000
        .EXAMPLE
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true
        .EXAMPLE
            # Get Overall Status of Edges in the specific Org

            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true| select Name,@{N="OverAll Status";E={$_.status}},@{N="Environment";E={$_.providerLabel}},@{N="Cloud Connectivity";E={$_.reportedStatus.deviceConnectionDetails.deviceStatus}}

            # Get Edge Module Status

            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -reportedStatus $true | select name,@{n='ADModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "ad-module"){$rs.moduleStatus}}}},@{n='UAGModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "sg-uag-module"){$rs.moduleStatus}}}},@{n='AVModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "av-azure-module"){$rs.moduleStatus}}}},@{n='InfraAzureModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "infra-azure-module"){$rs.moduleStatus}}}},@{n='AgentModuleStatus';e={foreach ($rs in $_.reportedStatus.moduleConnectionDetails){if($rs.moduleName -like "agent-module"){$rs.moduleStatus}}}} | ft

            # Get SSO Status

            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-002a5ed2db92 -reportedStatus $true | Select Name,@{N="SSOName";E={$_.ssoConfigurations.name}},@{N="SSOcaMode";E={$_.ssoConfigurations.caMode}},@{N="SSOcaType";E={$_.ssoConfigurations.caType}},@{N="SSO Status";E={$_.ssoConfigurations.status.message}} | ft

            # Edge Modules status in a table format
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -DeviceStatus

            # SSO Details in a table format
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -SSOStatus

            # Edge Overall Summary in a table format
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -OverallStatus

            # Export Edge Device Status to CSV
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -DeviceStatus -ExportFriendly | Export-Csv -Path "edge-device-status.csv" -NoTypeInformation

            # Export SSO Status to CSV
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -SSOStatus -ExportFriendly | Export-Csv -Path "edge-sso-status.csv" -NoTypeInformation

            # Export Overall Status to CSV
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -OverallStatus -ExportFriendly | Export-Csv -Path "edge-overall-status.csv" -NoTypeInformation

            # Detailed summary for all edges
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary

            # Detailed summary for a specific edge
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -EdgeDeploymentId 677fa6f30ab0067dc606ad25 -Summary

            # Export Summary to CSV
            Get-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "edge-summary.csv" -NoTypeInformation



    #>
    [CmdletBinding(DefaultParameterSetName = 'OrgId')]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ParameterSetName = 'OrgId')]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [bool]$reportedStatus = $true,
        [string]$EdgeDeploymentId,

        [Parameter(Mandatory = $false)]
        [switch]$DeviceStatus,
        [switch]$SSOStatus,
        [switch]$OverallStatus,
        [switch]$Summary,

        [Parameter(Mandatory = $false)]
        [switch]$ExportFriendly

    )

    # Ensure access token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    
    if ($currentTime -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired. Renew the token using Get-HCSAccessToken and run the command again."
        return
    }
    else {
        Write-Verbose "Token is valid"
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Parameter validation
    if ($ExportFriendly -and -not ($DeviceStatus -or $SSOStatus -or $OverallStatus -or $Summary)) {
        Write-Host -ForegroundColor Red "The -ExportFriendly parameter can only be used with -DeviceStatus, -SSOStatus, -OverallStatus, or -Summary"
        return
    }

    # Ensure -DeviceStatus and -OverallStatus are only used for list operations (when EdgeDeploymentId is NOT provided)
    if ($PSBoundParameters.ContainsKey('EdgeDeploymentId') -and ($DeviceStatus -or $OverallStatus)) {
        Write-Host -ForegroundColor Red "The -DeviceStatus and -OverallStatus switches are only supported when -EdgeDeploymentId is NOT provided. Remove -EdgeDeploymentId or omit these switches."
        return
    }

    # -Summary is supported with or without -EdgeDeploymentId; -SSOStatus is list-only too
    if ($PSBoundParameters.ContainsKey('EdgeDeploymentId') -and $SSOStatus) {
        Write-Host -ForegroundColor Red "The -SSOStatus switch is only supported when -EdgeDeploymentId is NOT provided."
        return
    }


    # Build base URL
    $baseUri = "https://cloud-sg.horizon.omnissa.com/admin/v2/edge-deployments"
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }

    # Prepare query parameters
    $queryParams = @{

    }

    if ($OrgId -and !$EdgeDeploymentId) {
        $queryParams["org_id"] = $OrgId
        $queryParams["include_reported_status"] = $reportedStatus
        $queryParams["size"] = 200
        $queryParams["sort"] = "asc"
        # Construct the final URI with parameters
        $uri = $baseUri + "?" + (($queryParams.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "&")
        Write-Verbose " URL - $uri "
    }
    elseif($OrgId -and $EdgeDeploymentId){
        # Construct the final URI with parameters
        $uri = $baseUri + "/$EdgeDeploymentId" + "?" + "org_id=$OrgId"
        Write-Verbose " URL - $uri "
    }
    elseif(!$OrgId -and $EdgeDeploymentId){
        # Construct the final URI with parameters
        $uri = $baseUri + "/$EdgeDeploymentId" + "?" + "org_id=$OrgId"
        Write-Verbose " URL - $uri "
    }
    elseif(!$OrgId -and !$EdgeDeploymentId){
        $queryParams["org_id"] = $OrgId
        $queryParams["include_reported_status"] = $reportedStatus
        $queryParams["size"] = 200
        $queryParams["sort"] = "asc"
        # Construct the final URI with parameters
        $uri = $baseUri + "?" + (($queryParams.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "&")
        Write-Verbose " URL - $uri "
    }



    # Make the API call
    try {
        $response = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers -ErrorAction Stop
        Write-Verbose $response
        if ($response.psobject.properties | Where-Object { $_.Name -eq "content" }) {
            $initial_data = $response.content
        }
        else {
            $initial_data = $response
        }
        write-verbose "$initial_data"
        
        # status switch cases - display the data in a user-friendly format , this information won't be exportable to csv
        if ($DeviceStatus) {

            $info = @(foreach ($data in $initial_data) {
                    $moduleDetails = @()
                    if (($data.PSObject.Properties['reportedStatus']) -and
                        ($data.reportedStatus) -and
                        ($data.reportedStatus.PSObject.Properties['moduleConnectionDetails']) -and
                        ($data.reportedStatus.moduleConnectionDetails)) {
                        $moduleDetails = @($data.reportedStatus.moduleConnectionDetails)
                    }

                    $getModuleStatus = {
                        param([string]$ModuleName)
                        $module = $moduleDetails | Where-Object {
                            ($_ ) -and
                            ($_.PSObject) -and
                            ($_.PSObject.Properties['moduleName']) -and
                            ($_.moduleName -like $ModuleName)
                        } | Select-Object -First 1

                        if ($module -and $module.PSObject.Properties['moduleStatus'] -and $module.moduleStatus) {
                            return $module.moduleStatus
                        }
                        return "-"
                    }

                    # Create a custom object for each Edge with selected properties
                    [PSCustomObject]@{
                        Name = if ($data.PSObject.Properties['name'] -and $data.name) { $data.name } else { "-" }
                        Edge = if (($data.PSObject.Properties['reportedStatus']) -and
                                   ($data.reportedStatus) -and
                                   ($data.reportedStatus.PSObject.Properties['deviceConnectionDetails']) -and
                                   ($data.reportedStatus.deviceConnectionDetails) -and
                                   ($data.reportedStatus.deviceConnectionDetails.PSObject.Properties['deviceStatus'])) { $data.reportedStatus.deviceConnectionDetails.deviceStatus } else { "-" }
                        AD = & $getModuleStatus "ad-module"
                        UAG = & $getModuleStatus "sg-uag-module"
                        AV = & $getModuleStatus "av-azure-module"
                        InfraAzure = & $getModuleStatus "infra-azure-module"
                        Agent = & $getModuleStatus "agent-module"
                        Security = & $getModuleStatus "security-module"
                        SSO = if (-not $data.psobject.properties['authEngine'] -or !$data.authEngine -or $null -eq $data.authEngine -or $null -eq $data.authEngine.status -or $null -eq $data.authEngine.status.message ) { "Not Enabled"} 
                              elseif ($data.authEngine.status.message -eq "Deployed") { "Ready"} 
                              else { "Not Ready"}                       
                    }
                })
                Write-Verbose "Device Status Info: $info"
            
            if ($ExportFriendly) {
                return $info
            } else {
                return $info | Format-Table * -AutoSize
            }
        }
        elseif ($SSOStatus) {

            $info = @(foreach ($data in $initial_data) {
            # Create a custom object for each Edge with selected properties
            if(-not $data.PSObject.Properties['ssoConfigurations'] -or !$data.ssoConfigurations) {
                [PSCustomObject]@{
                        Name = if ($data.PSObject.Properties['name'] -and $data.name) { $data.name } else { "-" }
                        SSO_Name = "Not Configured"
                        SSO_CA_Mode = "Not Configured"
                        SSO_CA_Type = "Not Configured"
                        SSO_Status =  "Not Configured"            
                }
            }
            else{
                [PSCustomObject]@{
                        Name = if ($data.PSObject.Properties['name'] -and $data.name) { $data.name } else { "-" }
                        SSO_Name = $data.ssoConfigurations.name
                        SSO_CA_Mode = $data.ssoConfigurations.caMode
                        SSO_CA_Type = $data.ssoConfigurations.caType
                        SSO_Status =  $data.ssoConfigurations.status.message            
                    }
                }
            })
            
            if ($ExportFriendly) {
                return $info
            } else {
                return $info | Format-Table * -AutoSize
            }
        }
        elseif ($OverallStatus) {
            $info = @(foreach ($data in $initial_data) {
            # Create a custom object for each Edge with selected properties
                $cloudConnectivity = if (($data.PSObject.Properties['reportedStatus']) -and
                                         ($data.reportedStatus) -and
                                         ($data.reportedStatus.PSObject.Properties['deviceConnectionDetails']) -and
                                         ($data.reportedStatus.deviceConnectionDetails) -and
                                         ($data.reportedStatus.deviceConnectionDetails.PSObject.Properties['deviceStatus']) -and
                                         ($data.reportedStatus.deviceConnectionDetails.deviceStatus)) {
                    $data.reportedStatus.deviceConnectionDetails.deviceStatus
                } else { "-" }
                
                [PSCustomObject]@{
                        Name = if ($data.PSObject.Properties['name'] -and $data.name) { $data.name } else { "-" }
                        Overall_Status = if ($data.PSObject.Properties['status'] -and $data.status) { $data.status } else { "-" }
                        Environment = if ($data.PSObject.Properties['providerLabel'] -and $data.providerLabel) { $data.providerLabel } else { "-" }
                        Cloud_Connectivity = $cloudConnectivity         
                }
            })
            
            if ($ExportFriendly) {
                return $info
            } else {
                return $info | Format-Table * -AutoSize
            }
        }
        elseif ($Summary) {
            $summaryObjects = @(foreach ($data in $initial_data) {

                # Deployment Status
                $deployStatus = if ($data.PSObject.Properties['status'] -and $data.status) {
                    switch ($data.status) {
                        "READY"   { "Ready" }
                        default   { $data.status }
                    }
                } else {
                    "-"
                }

                # Connectivity Status
                $connectivityStatus = if (($data.PSObject.Properties['reportedStatus']) -and
                                          ($data.reportedStatus) -and
                                          ($data.reportedStatus.deviceConnectionDetails) -and
                                          ($data.reportedStatus.deviceConnectionDetails.deviceStatus)) {
                    $data.reportedStatus.deviceConnectionDetails.deviceStatus
                } else { "-" }

                # Deployment Type & derived fields (HA, Version, Outbound Type)
                $isCluster = if (($data.PSObject.Properties['deploymentModeDetails']) -and
                                 ($data.deploymentModeDetails) -and
                                 ($data.deploymentModeDetails.type)) {
                    $data.deploymentModeDetails.type -eq "CLUSTER"
                } else {
                    $false
                }

                $deployType = if ($isCluster) { "AKS" } else { "VM" }

                $haEnabled  = if ($isCluster) { "Enabled" } else { "Disabled" }

                $version = if ($isCluster) {
                    if (($data.PSObject.Properties['deploymentModeDetails']) -and
                        ($data.deploymentModeDetails) -and
                        ($data.deploymentModeDetails.PSObject.Properties['attributes']) -and
                        ($data.deploymentModeDetails.attributes) -and
                        ($data.deploymentModeDetails.attributes.PSObject.Properties['desiredKubernetesVersion']) -and
                        ($data.deploymentModeDetails.attributes.desiredKubernetesVersion)) {
                        $data.deploymentModeDetails.attributes.desiredKubernetesVersion
                    } else { "-" }
                } else {
                    if (($data.PSObject.Properties['reportedStatus']) -and
                        ($data.reportedStatus) -and
                        ($data.reportedStatus.PSObject.Properties['edgeGwProperties']) -and
                        ($data.reportedStatus.edgeGwProperties) -and
                        ($data.reportedStatus.edgeGwProperties.PSObject.Properties['version']) -and
                        ($data.reportedStatus.edgeGwProperties.version)) {
                        $data.reportedStatus.edgeGwProperties.version
                    } else { "-" }
                }

                $outboundType = if ($isCluster) {
                    if (($data.PSObject.Properties['deploymentModeDetails']) -and
                        ($data.deploymentModeDetails) -and
                        ($data.deploymentModeDetails.PSObject.Properties['attributes']) -and
                        ($data.deploymentModeDetails.attributes) -and
                        ($data.deploymentModeDetails.attributes.PSObject.Properties['outboundType']) -and
                        ($data.deploymentModeDetails.attributes.outboundType)) {
                        $data.deploymentModeDetails.attributes.outboundType
                    } else {
                        "-"
                    }
                } else {
                    "-"
                }

                # User Assigned Managed Identity
                $managedIdentity = if (($data.PSObject.Properties['deploymentModeDetails']) -and
                                        ($data.deploymentModeDetails) -and
                                        ($data.deploymentModeDetails.PSObject.Properties['attributes']) -and
                                        ($data.deploymentModeDetails.attributes)) {
                    if (($data.deploymentModeDetails.attributes.PSObject.Properties['userAssignedIdentityName']) -and
                        ($data.deploymentModeDetails.attributes.userAssignedIdentityName)) {
                        $data.deploymentModeDetails.attributes.userAssignedIdentityName
                    } elseif (($data.deploymentModeDetails.attributes.PSObject.Properties['userAssignedIdentity']) -and
                              ($data.deploymentModeDetails.attributes.userAssignedIdentity)) {
                        $data.deploymentModeDetails.attributes.userAssignedIdentity
                    } else {
                        "-"
                    }
                } else {
                    "-"
                }

                # Management Network (data sub-object)
                $mgmtNet = if (($data.PSObject.Properties['infrastructure']) -and
                               ($data.infrastructure) -and
                               ($data.infrastructure.PSObject.Properties['managementNetwork']) -and
                               ($data.infrastructure.managementNetwork) -and
                               ($data.infrastructure.managementNetwork.PSObject.Properties['data']) -and
                               ($data.infrastructure.managementNetwork.data)) {
                    $data.infrastructure.managementNetwork.data
                } else {
                    $null
                }
                $mgmtNetName = if (($mgmtNet) -and
                                  ($mgmtNet.PSObject.Properties['name']) -and
                                  ($mgmtNet.name)) {
                    $mgmtNet.name
                } else {
                    "-"
                }
                $mgmtNetCIDR = if (($mgmtNet) -and
                                  ($mgmtNet.PSObject.Properties['cidr']) -and
                                  ($mgmtNet.cidr)) {
                    $mgmtNet.cidr
                } else {
                    "-"
                }

                # Service / Pod CIDR (AKS only)
                $serviceCidr = if ($isCluster) {
                    if (($data.PSObject.Properties['deploymentModeDetails']) -and
                        ($data.deploymentModeDetails) -and
                        ($data.deploymentModeDetails.PSObject.Properties['attributes']) -and
                        ($data.deploymentModeDetails.attributes)) {
                        if (($data.deploymentModeDetails.attributes.PSObject.Properties['serviceCidr']) -and
                            ($data.deploymentModeDetails.attributes.serviceCidr)) {
                            $data.deploymentModeDetails.attributes.serviceCidr
                        } elseif (($data.deploymentModeDetails.attributes.PSObject.Properties['servicecidr']) -and
                                  ($data.deploymentModeDetails.attributes.servicecidr)) {
                            $data.deploymentModeDetails.attributes.servicecidr
                        } else {
                            "-"
                        }
                    } else {
                        "-"
                    }
                } else {
                    "-"
                }
                $podCidr = if ($isCluster) {
                    if (($data.PSObject.Properties['deploymentModeDetails']) -and
                        ($data.deploymentModeDetails) -and
                        ($data.deploymentModeDetails.PSObject.Properties['attributes']) -and
                        ($data.deploymentModeDetails.attributes)) {
                        if (($data.deploymentModeDetails.attributes.PSObject.Properties['podCidr']) -and
                            ($data.deploymentModeDetails.attributes.podCidr)) {
                            $data.deploymentModeDetails.attributes.podCidr
                        } elseif (($data.deploymentModeDetails.attributes.PSObject.Properties['podcidr']) -and
                                  ($data.deploymentModeDetails.attributes.podcidr)) {
                            $data.deploymentModeDetails.attributes.podcidr
                        } else {
                            "-"
                        }
                    } else {
                        "-"
                    }
                } else {
                    "-"
                }

                # Proxy
                $hasProxy = (($data.PSObject.Properties['proxyConfiguration']) -and ($data.proxyConfiguration)) -eq $true
                $proxyName = if (($hasProxy) -and ($data.proxyConfiguration.PSObject.Properties['proxyName'])) {
                    $data.proxyConfiguration.proxyName
                } else {
                    "-"
                }
                $proxyHost = if (($hasProxy) -and ($data.proxyConfiguration.PSObject.Properties['proxyHost'])) {
                    $data.proxyConfiguration.proxyHost
                } else {
                    "-"
                }
                $proxyPort = if (($hasProxy) -and ($data.proxyConfiguration.PSObject.Properties['proxyPort'])) {
                    $data.proxyConfiguration.proxyPort
                } else {
                    "-"
                }
                $proxySsl = if (($hasProxy) -and ($data.proxyConfiguration.PSObject.Properties['sslEnabled'])) {
                    $data.proxyConfiguration.sslEnabled
                } else {
                    "-"
                }
                $proxyType = if (($hasProxy) -and ($data.proxyConfiguration.PSObject.Properties['proxyType'])) {
                    $data.proxyConfiguration.proxyType
                } else {
                    "-"
                }

                # Resource tag sync status
                $tagSyncStatus = if (($data.PSObject.Properties['resourceTagStatus']) -and ($data.resourceTagStatus)) {
                    switch ($data.resourceTagStatus) {
                        "SYNCED"       { "Synced" }
                        "SYNC_PENDING" { "Pending" }
                        default        { $data.resourceTagStatus }
                    }
                } else {
                    "-"
                }

                # Azure Resource Tags (key : value pairs)
                $azureTags = if (($data.PSObject.Properties['resourceTags']) -and ($data.resourceTags)) {
                    ($data.resourceTags.PSObject.Properties | ForEach-Object { "$($_.Name) : $($_.Value)" }) -join ", "
                } else {
                    "-"
                }

                # vmHub Region
                $vmHubRegion = if (($data.PSObject.Properties['hdc']) -and
                                   ($data.hdc) -and
                                   ($data.hdc.vmHubName)) {
                    $data.hdc.vmHubName
                } else {
                    "-"
                }

                # Provider
                $provider = if (($data.PSObject.Properties['providerLabel']) -and ($data.providerLabel)) {
                    $data.providerLabel
                } else {
                    "-"
                }

                # Location
                $location = if (($data.PSObject.Properties['location']) -and ($data.location)) {
                    $data.location
                } else {
                    "-"
                }

                # Private Endpoint IPs (Primary / Secondary from HA details)
                $haDetails = if (($data.PSObject.Properties['privateEndpointHADetails']) -and
                                ($data.privateEndpointHADetails)) {
                    $data.privateEndpointHADetails
                } else {
                    $null
                }
                $privateEndpointIPPrimary = if (($haDetails) -and
                                                ($haDetails.PSObject.Properties['primaryPrivateEndpointDetails']) -and
                                                ($haDetails.primaryPrivateEndpointDetails) -and
                                                ($haDetails.primaryPrivateEndpointDetails.PSObject.Properties['ip']) -and
                                                ($haDetails.primaryPrivateEndpointDetails.ip)) {
                    $haDetails.primaryPrivateEndpointDetails.ip
                } else {
                    "-"
                }
                $privateEndpointIPSecondary = if (($haDetails) -and
                                                 ($haDetails.PSObject.Properties['standbyPrivateEndpointDetails']) -and
                                                 ($haDetails.standbyPrivateEndpointDetails) -and
                                                 ($haDetails.standbyPrivateEndpointDetails.PSObject.Properties['ip']) -and
                                                 ($haDetails.standbyPrivateEndpointDetails.ip)) {
                    $haDetails.standbyPrivateEndpointDetails.ip
                } else {
                    "-"
                }

                # SSO Type
                $ssoType = if (($data.PSObject.Properties['ssoConfigurations']) -and
                               ($data.ssoConfigurations) -and
                               ($data.ssoConfigurations.caType)) {
                    $data.ssoConfigurations.caType
                } else {
                    "-"
                }

                [PSCustomObject]@{
                    Name                           = if ($data.PSObject.Properties['name'] -and $data.name) { $data.name } else { "-" }
                    Deployment_Status              = $deployStatus
                    Connectivity_Status            = $connectivityStatus
                    Deployment_Type                = $deployType
                    High_Availability              = $haEnabled
                    Version                        = $version
                    Cluster_Outbound_Type          = $outboundType
                    User_Assigned_Managed_Identity = $managedIdentity
                    Management_Network_Name        = $mgmtNetName
                    Management_Network_CIDR        = $mgmtNetCIDR
                    Service_CIDR                   = $serviceCidr
                    Pod_CIDR                       = $podCidr
                    Proxy_Name                     = $proxyName
                    Proxy_Host                     = $proxyHost
                    Proxy_Port                     = $proxyPort
                    Proxy_SSL                      = $proxySsl
                    Proxy_Type                     = $proxyType
                    Resource_Tag_Sync_Status       = $tagSyncStatus
                    Azure_Resource_Tags            = $azureTags
                    vmHub_Region                   = $vmHubRegion
                    Provider                       = $provider
                    Location                       = $location
                    Private_Endpoint_IP_Primary    = $privateEndpointIPPrimary
                    Private_Endpoint_IP_Secondary  = $privateEndpointIPSecondary
                    SSO_Type                       = $ssoType
                    FQDN                           = if ($data.PSObject.Properties['fqdn'] -and $data.fqdn) { $data.fqdn } else { "-" }
                }
            })

            if ($ExportFriendly) {
                return $summaryObjects
            } else {
                foreach ($obj in $summaryObjects) {
                    Write-Host ""
                    Write-Host ("Edge : {0}" -f $obj.Name) -ForegroundColor Cyan
                    Write-Host ("-" * 65)
                    Write-Host ("  {0,-40} : {1}" -f "Deployment Status",              $obj.Deployment_Status)
                    Write-Host ("  {0,-40} : {1}" -f "Connectivity Status",            $obj.Connectivity_Status)
                    Write-Host ("  {0,-40} : {1}" -f "Deployment Type",                $obj.Deployment_Type)
                    Write-Host ("  {0,-40} : {1}" -f "High Availability",              $obj.High_Availability)
                    Write-Host ("  {0,-40} : {1}" -f "Version",                        $obj.Version)
                    Write-Host ("  {0,-40} : {1}" -f "Cluster Outbound Type",          $obj.Cluster_Outbound_Type)
                    Write-Host ("  {0,-40} : {1}" -f "User Assigned Managed Identity", $obj.User_Assigned_Managed_Identity)
                    Write-Host ("  {0,-40} : {1}" -f "Management Network Name",        $obj.Management_Network_Name)
                    Write-Host ("  {0,-40} : {1}" -f "Management Network CIDR",        $obj.Management_Network_CIDR)
                    Write-Host ("  {0,-40} : {1}" -f "Service CIDR",                   $obj.Service_CIDR)
                    Write-Host ("  {0,-40} : {1}" -f "Pod CIDR",                       $obj.Pod_CIDR)
                    Write-Host ("  {0,-40} : {1}" -f "Proxy Name",                     $obj.Proxy_Name)
                    Write-Host ("  {0,-40} : {1}" -f "Proxy Host",                     $obj.Proxy_Host)
                    Write-Host ("  {0,-40} : {1}" -f "Proxy Port",                     $obj.Proxy_Port)
                    Write-Host ("  {0,-40} : {1}" -f "Proxy SSL",                      $obj.Proxy_SSL)
                    Write-Host ("  {0,-40} : {1}" -f "Proxy Type",                     $obj.Proxy_Type)
                    Write-Host ("  {0,-40} : {1}" -f "Resource Tag Sync Status",       $obj.Resource_Tag_Sync_Status)
                    Write-Host ("  {0,-40} : {1}" -f "Azure Resource Tags",            $obj.Azure_Resource_Tags)
                    Write-Host ("  {0,-40} : {1}" -f "vmHub Region",                   $obj.vmHub_Region)
                    Write-Host ("  {0,-40} : {1}" -f "Provider",                       $obj.Provider)
                    Write-Host ("  {0,-40} : {1}" -f "Location",                       $obj.Location)
                    Write-Host ("  {0,-40} : {1}" -f "Private Endpoint IP (Primary)",  $obj.Private_Endpoint_IP_Primary)
                    Write-Host ("  {0,-40} : {1}" -f "Private Endpoint IP (Secondary)",$obj.Private_Endpoint_IP_Secondary)
                    Write-Host ("  {0,-40} : {1}" -f "SSO Type",                       $obj.SSO_Type)
                    Write-Host ("  {0,-40} : {1}" -f "FQDN",                           $obj.FQDN)
                    Write-Host ("-" * 65)
                }
            }
        }
        else {
            $initial_data 
        }   
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSEdge: Unable to retrieve Edge details with the given parameters"
        Write-Host -ForegroundColor Red ($_ | Out-String)
        return
    }
}


function Get-HCSUserAssignedIdentities {
    <#
        .SYNOPSIS
            Retrieves User assigned identitites created in the Azure in the specific provider region.
        .DESCRIPTION
            Retrieves User assigned identitites created in the Azure in the specific provider region.     
        .PARAMETER OrgId
            Provide the long orgId
        .PARAMETER ProviderId
            Provide the ProviderId to retrieve the User Assigned Identities
        .EXAMPLE
            # Remove the eititlement 
                Get-HCSUserAssignedIdentities -orgId f9b98412-658b-45db-a06b-000000000000 -ProviderId 672bxxxxxx4exxd 

    #>
    [CmdletBinding()]
    Param(

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [Alias('ProviderId')]
        [string]$ProviderInstanceId


    )

    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    Write-Verbose $tokenexpiry
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    try {
        $urlUserIdentity = "https://cloud-sg.horizon.omnissa.com/admin/v2/providers/azure/instances/$ProviderInstanceId/user-assigned-identities?org_id=$OrgId&page=0&size=100&sort=asc"
        $response = Invoke-RestMethod -Uri $urlUserIdentity -Method GET -Headers $headers -ErrorAction Stop
        return $response.content

    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSUserAssignedIdentities: Failed to retrieve the User Assigned Identities from Azure "
        Write-Host ($_ | Out-String)
        return
    }


}

function New-HCSEdge {
    <#  
        .SYNOPSIS  
            Creates a New Edge with provided parameters in next-gen Org  
        .DESCRIPTION  
            Creates a New Edge with provided parameters in next-gen Org   
            If a JSON payload exists, there is no need to pass any parameters, as the cmdlet will read the information from the JSON file and create the pool accordingly.
            However, if the JSON parameters are not provided, you must pass the following mandatory parameters:
                OrgId,EdgeName,PoolGroupType,EdgeType,ProviderId,Subnet,UserAssignedIdentity,EdgeOutboundType,LogoffDisconnectedSessions,podCIDR,serviceCIDR
        .PARAMETER OrgId  
            The long OrgId for the organization. Please copy and input the OrgId into this parameter.  
        .PARAMETER EdgeName
            Name of the Edge.
        .PARAMETER EdgeType
            Provide the EdgeType - allowed values are 'AKS', 'VM'
        .PARAMETER ProviderId
            Provide the ProviderId, Get-HCSProvider can help getting this information
            Example: 
            Get-HCSProvider | select Name,@{N="ProviderId";E={$_.id}},@{N="SubscriptionId";E={$_.providerDetails.data.subscriptionId}},@{N="DirectoryId";E={$_.providerDetails.data.directoryId}},@{N="ApplicationId";E={$_.providerDetails.data.applicationId}},@{N="Azure Region";E={$_.providerDetails.data.region}} | ft -AutoSize
        .PARAMETER Subnet
            Provide the Management subnet details for deploying edge
            Example : 
            1 - Get vNet Details - copy the id
                Get-HCSNetworks -ProviderInstanceId 672a1e709c27cc5be95a7061 -OrgId f9b98412-658b-45db-a06b-000000000000 
            2 - by using id (vNetId) fetch the subnet details where we wouldlike to deploy the edge
            $subnet01=Get-HCSSubnets -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderId 6450e94c5dxxxxxx3ded -Environment azure -VnetId "/subscriptions/axxxx-2xx2-4xx3-xxfc-8xxxxxdxx/resourceGroups/HCS_DEV_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEV_VNET_01" | ? {$_.id -match  "Management"}
            3 - if there are more subnets with the name of Management then pick one in random
            $randomManagementSubnet = $subnet01[(Get-Random -Maximum ([array]$subnet01).count)]
        .PARAMETER UserAssignedIdentity
            Provide UserAssignedIdentity complete ID
            Example:
            Get-HCSUserAssignedIdentities -ProviderId 6450xxxxxxxxd -OrgId f9b98412-658b-45db-a06b-000000000000 
            Copy the complete ID
        .PARAMETER EdgeOutboundType
            provide EdgeOutboundType - allowed values are NAT_GATEWAY , USER_DEFINED_ROUTES
        .PARAMETER podCIDR
            Provide the podCIDR
            provide the CIDR range with minimum /21
        .PARAMETER serviceCIDR
            Provide the serviceCIDR
            provide the CIDR range with minimum /27
        .PARAMETER resourceTags
            Provide the resourceTags for resource groups , this parameter accept multiple  values and specify them as comma separated
        .PARAMETER enablePrivateEndpoint
            PrivateLink support for VDI's to Horizon control plane connectivity - default enabled
        .PARAMETER proxyName
            Optional paramter - Provide proxyName . this name will be used to identify the proxy configuration    
        .PARAMETER proxyHost
            Optional paramter - Provide the proxy server IP or FQDN
        .PARAMETER proxyPort
            optional paramter - Provide proxyPort
        .PARAMETER proxyUsername
            optional paramter - Provide proxyUsername
        .PARAMETER proxyPassword
            Optional paramter - Provide proxyPassword.
        .PARAMETER proxySSLEnabled
            Optional paramter - Provide proxySSLEnabled
        .PARAMETER proxyCertificate
            Optional paramter - Provide proxyCertificate
        .PARAMETER JsonFilePath
            Provide the path to JSON file
        .EXAMPLE
            # - For AKS: require OrgId, EdgeName, EdgeType, ProviderId, Subnet, UserAssignedIdentity, EdgeOutboundType, podCIDR, serviceCIDR
            # - For VM : require OrgId, EdgeName, EdgeType, ProviderId, Subnet (EdgeOutboundType and UserAssignedIdentity are NOT required)
            # Edge creation by providing JSON file

                New-HCSEdge -JsonFilePath "C:/temp/new-edge-01.json" -Verbose

            # Edge Creation - AKS EdgeType

                New-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -EdgeName "Power-Edge-01" -EdgeType AKS -ProviderId 63200xxxxxxxxbf65xx -Subnet $subnet -UserAssignedIdentity "/subscriptions/2xxx5-3xx-4axx-9xx7-2xxxxxfb3/resourcegroups/HCS_DEVOPS_RG_1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/hcsdevops-03-aks-identity" -EdgeOutboundType NAT_GATEWAY -podCIDR "10.251.8.0/21" -serviceCIDR "10.251.0.0/27" -Verbose

            # Edge Creation - VM EdgeType

                New-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -EdgeName "Horizon-Edge-WestUS2" -EdgeType VM -ProviderId 697eff5dd5c0216ae7b0eedd -Subnet $subnet -Verbose

    #>
    param(

        [Parameter(Mandatory = $false, Position = 0, ParameterSetName = 'JsonInput')]
        [ValidateNotNullOrEmpty()]
        [String]$JsonFilePath,

        [Parameter(Mandatory = $false)]
        [string]$EdgeName,

        [Parameter(Mandatory = $false)]
        [string]$Description,

        [Parameter(Mandatory = $false)]
        [ValidateSet('AKS', 'VM')]
        [string]$EdgeType,

        [Parameter(Mandatory = $false)]
        [string]$ProviderId,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$Subnet,

        [Parameter(Mandatory = $false)]
        [string]$UserAssignedIdentity,

        [Parameter(Mandatory = $false)]
        [ValidateSet('NAT_GATEWAY', 'USER_DEFINED_ROUTES')]
        [string]$EdgeOutboundType,
        
        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
                # validate CIDR format
                if ($_ -match '^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/([0-9]|[12][0-9]|3[01])$') {
                    $subnet = [int]($_ -split '/')[1]
                    if ($subnet -le 21) {
                        $true
                    }
                    else {
                        Throw "The value '$_' has a subnet mask larger than /21. Please provide a CIDR like '10.251.8.0/21' or smaller."
                    }
                }
                else {
                    Throw "The value '$_' is not a valid CIDR format. Please provide a value like '10.251.250.8/21'."
                }
            })]
        [string]$podCIDR,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
                # validate CIDR format
                if ($_ -match '^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/([0-9]|[12][0-9]|3[01])$') {
                    $subnetMask = [int]($_ -split '/')[1]
                    if ($subnetMask -le 27) {
                        $true 
                    }
                    else {
                        Throw "The value '$_' has a subnet mask larger than /27. Please provide a CIDR like '10.251.0.0/27' or smaller."
                    }
                }
                else {
                    Throw "The value '$_' is not a valid CIDR format. Please provide a value like '10.251.0.0/27'."
                }
            })]
        [string]$serviceCIDR,

        [Parameter(Mandatory = $false)]
        [String[]]$resourceTags = @(),

        [Parameter(Mandatory = $false)]
        [string]$enablePrivateEndpoint = $true,

        [Parameter(Mandatory = $false)]
        [string]$proxyName,

        [Parameter(Mandatory = $false)]
        [string]$proxyHost,

        [Parameter(Mandatory = $false)]
        [int]$proxyPort,

        [Parameter(Mandatory = $false)]
        [ValidateSet('HTTP', 'HTTPS')]
        [string]$proxyType = "HTTP",

        [Parameter(Mandatory = $false)]
        [string]$proxyUsername,
        [string]$proxyPassword,

        [Parameter(Mandatory = $false)]
        [Boolean]$proxySSLEnabled = $false,

        [Parameter(Mandatory = $false)]
        [string]$proxyCertificate 
    )

    Process {
        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "$tokenExpiry"
        if ((Get-Date).AddMinutes(5) -lt $tokenExpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }
        
        # If OrgId not provided, try to extract from token context_name
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) {
                Write-Verbose "Using orgId from token context: $tokenOrg"
                $OrgId = $tokenOrg
            }
        }
        elseif ($OrgId) {
            Write-Verbose "Using provided OrgId: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }

        try {
            if ($JsonFilePath) {
                # Check if the JSON file exists
                if (-not (Test-Path -Path $JsonFilePath)) {
                    Throw "The specified JSON file '$JsonFilePath' does not exist."
                }
                # Read and parse the JSON file
                $jsonPayload = Get-Content -Path $JsonFilePath -Raw | ConvertFrom-Json
                # Convert the JSON object back to a string for the payload
                $payloadJson = $jsonPayload | ConvertTo-Json -Depth 10
                Write-Verbose "JsonInput provided is - $payloadJson"
            }
            else {
                # Check if Mandatory parameters are provided depending on EdgeType
                # - For AKS: require OrgId, EdgeName, EdgeType, ProviderId, Subnet, UserAssignedIdentity, EdgeOutboundType, podCIDR, serviceCIDR
                # - For VM : require OrgId, EdgeName, EdgeType, ProviderId, Subnet (EdgeOutboundType and UserAssignedIdentity are NOT required)
                if ($EdgeType -eq 'AKS') {
                    $requiredParams = @('OrgId','EdgeName','EdgeType','ProviderId','Subnet','UserAssignedIdentity','EdgeOutboundType','podCIDR','serviceCIDR')
                }
                elseif ($EdgeType -eq 'VM') {
                    $requiredParams = @('OrgId','EdgeName','EdgeType','ProviderId','Subnet')
                }
                else {
                    Write-Host -ForegroundColor Red "New-HCSEdge: EdgeType is not specified"
                    return
                }

                $missing = $requiredParams | Where-Object { -not $PSBoundParameters.ContainsKey($_) }
                if ($missing) {
                    Write-Host -ForegroundColor Red "New-HCSEdge: Mandatory parameters missing: $($missing -join ', ')"
                    return
                }

                # Change the value based on EdgeOutboundtype
                if ($EdgeOutboundType -eq "NAT_GATEWAY") {
                    $OutboundType = "USER_ASSIGNED_NAT_GATEWAY"
                }
                elseif ($EdgeOutboundType -eq "USER_DEFINED_ROUTES") {
                    $OutboundType = "USER_DEFINED_ROUTING"
                }


                # Convert Subnet details to Hashtable
                $subnetHash = @{
                    kind = $Subnet.kind
                    id   = $Subnet.id 
                    data = $Subnet.data
                }
                Write-Verbose "Subnet hashTable - $subnetHash"

                # Validate ProviderID
                $ProviderIdCheck = Get-HCSProvider -OrgId $OrgId -ProviderId $providerId
                write-verbose "$ProviderIdCheck"
                if ($providerId -eq $ProviderIdCheck.id) {
                    write-verbose "ProviderId with $ProviderId exists"
                }
                else {
                    Write-Host -ForegroundColor Red " ProviderId $ProviderId doesn't seems to be exist , please check "
                    return
                }

                # Validate Subnet
                #write-verbose "provided subnet id - '$Subnet.id'"
                #write-verbose "provided subnet VNET id - '$Subnet.data.parent'"
                #$networks = Get-HCSSubnets -OrgId $OrgId -ProviderId $providerId -Environment azure -VnetId "$Subnet.data.parent"
                #write-verbose $networks
                #foreach ($Snet in $networks){
                #    write-verbose $Snet
                #    if($Snet.id -eq $Subnet.id){
                #        write-verbose "Provided Subnet exists"
                #    }
                #}

                # Validate UserAssignedIdentity (only required for AKS)
                if ($EdgeType -eq 'AKS') {
                    $identityCheck = Get-HCSUserAssignedIdentities -ProviderId $providerId -OrgId $OrgId | ? { $_.id -eq "$UserAssignedIdentity" }
                    write-verbose "$identityCheck"
                    if ($UserAssignedIdentity -eq $identityCheck.id) {
                        write-verbose "UserAssignedIdentity with $UserAssignedIdentity exists"
                    }
                    else {
                        Write-Host -ForegroundColor Red " UserAssignedIdentity $UserAssignedIdentity doesn't seems to be exist , please check "
                        return
                    }
                }

                # Trim EdgeName not more than 64 characters
                $edgeNameTrim = $EdgeName.substring(0, [System.Math]::Min(64, $EdgeName.Length))
                Write-Verbose "Trimmed edge name - $edgeNameTrim"

                # Trim EdgeName not more than 46 characters for AKS Cluster DNS Prefix
                $edgeNameTrimAKSDNS = $EdgeName.substring(0, [System.Math]::Min(46, $EdgeName.Length))
                Write-Verbose "Trimmed edge name - $edgeNameTrimAKSDNS"

                # Resource Tags Hash if present
                if ($resourceTags -and $resourceTags.Count -gt 0) {
                    $resourceTagsHash = @{}
                    foreach ($tag in $resourceTags) {
                        $parts = $tag -split '=', 2
                        if ($parts.Count -eq 2) {
                            $resourceTagsHash[$parts[0].Trim()] = $parts[1].Trim()
                        }
                    }
                    $rTags = $resourceTagsHash
                }
                else {
                    $rTags = @{}
                }
                Write-Verbose "resourceTags are $($rTags | ConvertTo-Json -Compress)"
            
                # Build common payload
                $commonPayload = @{
                    name                  = $edgeNameTrim
                    description           = if ($Description) { $Description } else { "" }
                    orgId                 = $OrgId
                    providerInstanceId    = $providerId
                    ssoConfigurations     = @()
                    infrastructure        = @{
                        managementNetwork = $subnetHash
                    }
                    resourceTags          = $rTags
                    enablePrivateEndpoint = $enablePrivateEndpoint
                }

                Write-Verbose "Common Payload without EdgeType & Proxy details: $($commonPayload | ConvertTo-Json -Depth 6)"

                if ($EdgeType -eq 'AKS') {
                    $commonPayload.deploymentModeDetails = @{
                        type       = "CLUSTER"
                        attributes = @{
                            numNodes      = "4"
                            identityId    = $UserAssignedIdentity
                            dnsNamePrefix = "$edgeNameTrimAKSDNS-k8s-dns"
                            podCidr       = $podCIDR
                            serviceCidr   = $serviceCIDR
                            outboundType  = $OutboundType
                        }
                    } 
                }
                elseif ($EdgeType -eq 'VM') {
                    $commonPayload.deploymentModeDetails = @{
                        type       = "VM"
                        attributes = @{}
                    }
                }

                if ($proxyName) {
                    $commonPayload.proxyConfiguration = @{
                        enabled    = $true
                        proxyName  = $proxyName
                        proxyHost  = $proxyHost
                        proxyPort  = $proxyPort
                        proxyType  = $proxyType
                        sslEnabled = $proxySSLEnabled
                    }
                }

                if ($proxyUsername) {
                    $commonPayload.username = $proxyUsername
                    $commonPayload.password = $proxyPassword
                }
                

                $payloadJson = $commonPayload | ConvertTo-Json -Depth 20
                Write-Verbose "Final Payload JSON: $payloadJson"
            }
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "New-HCSEdge: Edge Creation Request for $EdgeName failed for JsonInput generation"
            Write-Host -ForegroundColor Red ($_ | Out-String)
            return
        }

        try {
            $urlEdge = "https://cloud-sg.horizon.omnissa.com/admin/v2/edge-deployments"
            $dataCreateEdge = Invoke-WebRequest -Uri $urlEdge -Method POST -Headers $headers -Body $payloadJson -ErrorAction Stop

            if ($dataCreateEdge.StatusCode -eq 201) {
                Write-Verbose "New-HCSEdge: $Name Creation Request is accepted"
                $returnData = $dataCreateEdge.Content | ConvertTo-Json -Depth 6
                return $returnData
            }
            else {
                Write-Host -ForegroundColor Red "New-HCSEdge: Edge creation failed for $EdgeName"
                Write-Host ($dataCreateEdge | Out-String)
            }
        }
        catch {
            Write-Host -ForegroundColor Red "New-HCSEdge - Error creating Edge: $_"
        }
    }
}

function Set-HCSEdge {
    <#  
        .SYNOPSIS  
            Updates an existing Edge deployment.
        .DESCRIPTION  
            Updates one or more properties of an existing Edge deployment.
            Supports pipeline input from Get-HCSEdge (use -EdgeDeploymentId to ensure a single object is returned).
            Can also be called directly by providing -OrgId and -Id.
            At least one of -Name, -Description, or -ssoConfigurations must be specified.
        .PARAMETER OrgId
            The OrgId of the organization. Accepts pipeline input from Get-HCSEdge.
            If not provided directly, it is derived from the token context.
        .PARAMETER Id
            The unique Edge deployment ID. Accepts pipeline input from Get-HCSEdge.
            Use Get-HCSEdge to retrieve the correct ID.
        .PARAMETER Name
            New display name for the Edge deployment.
        .PARAMETER Description
            New description for the Edge deployment.
        .PARAMETER ssoConfigurations
            SSO configuration ID from Get-HCSSsoConfig. Pass an empty string "" to remove SSO.
        .EXAMPLE
            # Update Edge name via pipeline
            Get-HCSEdge -EdgeDeploymentId 677fa6f30ab0067dc606ad25 | Set-HCSEdge -Name "New-Edge-Name"

        .EXAMPLE
            # Update description directly
            Set-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Id 677fa6f30ab0067dc606ad25 -Description "Updated description"

        .EXAMPLE
            # Assign SSO configuration
            Set-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Id 677fa6f30ab0067dc606ad25 -ssoConfigurations "64529a78310c1f272dd55bac"

        .EXAMPLE
            # Remove SSO configuration
            Set-HCSEdge -OrgId f9b98412-658b-45db-a06b-000000000000 -Id 677fa6f30ab0067dc606ad25 -ssoConfigurations ""
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$Id,

        [Parameter(Mandatory = $false)]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [string]$Description,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            if ($_ -eq "" -or $_ -match '^6') {
                $true
            } else {
                throw "Value must be empty (to remove SSO) or a valid ssoConfigurationId starting with '6' from Get-HCSSsoConfig"
            }
        })]
        [string]$ssoConfigurations
    )

    process {

        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }
        Write-Verbose "Token is valid"

        # Derive OrgId from token if not provided
        if (-not $OrgId) {
            $OrgId = Get-HCSTokenContextName
            if (-not $OrgId) {
                Write-Host -ForegroundColor Red "Set-HCSEdge: OrgId not provided and could not be derived from token. Provide -OrgId"
                return
            }
            Write-Verbose "Using OrgId from token context: $OrgId"
        }

        # Validate Id
        if (-not $Id) {
            Write-Host -ForegroundColor Red "Set-HCSEdge: -Id is required. Use Get-HCSEdge to retrieve the Edge deployment ID."
            return
        }

        # Ensure at least one updatable parameter is provided
        if (-not $PSBoundParameters.ContainsKey('Name') -and
            -not $PSBoundParameters.ContainsKey('Description') -and
            -not $PSBoundParameters.ContainsKey('ssoConfigurations')) {
            Write-Host -ForegroundColor Yellow "Set-HCSEdge: No update parameters specified. Provide at least one of: -Name, -Description, -ssoConfigurations"
            return
        }

        Write-Verbose "Bound Parameters: $($PSBoundParameters.Keys -join ', ')"

        # Build payload
        $commonPayload = @{}

        if ($PSBoundParameters.ContainsKey('Name')) {
            $commonPayload.name = $Name
            Write-Verbose "Updating Name to: $Name"
        }

        if ($PSBoundParameters.ContainsKey('Description')) {
            $commonPayload.description = $Description
            Write-Verbose "Updating Description to: $Description"
        }

        if ($PSBoundParameters.ContainsKey('ssoConfigurations')) {
            if ([string]::IsNullOrEmpty($ssoConfigurations)) {
                $commonPayload.ssoConfigurations = @()
                Write-Verbose "Removing ssoConfigurations (setting to empty array)"
            } else {
                # Validate ssoConfigurationId exists in the org
                Write-Verbose "Validating ssoConfigurationId: $ssoConfigurations"
                $ssoCheck = Get-HCSSSOConfig -OrgId $OrgId | Where-Object { $_.id -eq $ssoConfigurations }
                if (-not $ssoCheck) {
                    Write-Host -ForegroundColor Red "Set-HCSEdge: SSO Configuration ID '$ssoConfigurations' not found in org '$OrgId'. Use Get-HCSSSOConfig to retrieve valid IDs."
                    return
                }
                Write-Verbose "SSO Configuration '$($ssoCheck.name)' (ID: $ssoConfigurations) validated successfully"
                $commonPayload.ssoConfigurations = @(@{ ssoConfigurationId = $ssoConfigurations })
                Write-Verbose "Updating ssoConfigurations to ID: $ssoConfigurations"
            }
        }

        $payloadJson = $commonPayload | ConvertTo-Json -Depth 6
        Write-Verbose "Final Payload JSON: $payloadJson"

        # PATCH call
        try {
            $edgeUpdateUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/edge-deployments/$Id" + "?org_id=$OrgId"
            Write-Verbose "PATCH URL: $edgeUpdateUrl"
            $result = Invoke-RestMethod -Uri $edgeUpdateUrl -Method PATCH -Headers $headers -Body $payloadJson -ErrorAction Stop
            Write-Verbose "Update successful"
            return $result
        }
        catch {
            Write-Host -ForegroundColor Red "Set-HCSEdge - Error updating Edge: $_"
        }
    }
}


function Get-HCSDatacenter {
    <#  
        .SYNOPSIS  
            Gets the next-gen datacenter details  
        .DESCRIPTION  
            Get-HCSDatacenter cmdlet retrieves the datacenter details for nextgen orgs
        .PARAMETER DatacenterId  
            DatacenterId from the  Get-HCSDatacenter output
        .PARAMETER VMhubs
            boolean and set to true , returns vmhub details for the specific datacenter
        .EXAMPLE
            Get-HCSDatacenter

            Get-HCSDatacenter -DatacenterId 5ff60e60061ff8900000

            Get-HCSDatacenter -DatacenterId 5ff60e60061ff8900000 -VMhubs $true
    #>

    param(

        [Parameter(Mandatory = $false)]
        [string]$DatacenterId,

        [Parameter(Mandatory = $false)]
        [boolean]$VMhubs = $true
    )

    process {

        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'Accept'        = "application/json"
        }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "$tokenExpiry"
        if ((Get-Date).AddMinutes(5) -lt $tokenExpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        # Build base URL
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/org-service/v1/datacenters"
        if ($PSBoundParameters.ContainsKey('DatacenterId')) {
            $baseUrl += "/$DatacenterId"
            if ($PSBoundParameters.ContainsKey('VMhubs')) {
                $baseUrl += "/vmhubs"
            }
        } elseif ($PSBoundParameters.ContainsKey('VMhubs')) {
            Write-Host -ForegroundColor Yellow "Get-HCSDatacenter - DatacenterId is mandatory to fetch the Vmhubs information"
            return
        } 
        write-verbose "Final URL - $baseUrl"

        try {
            $dataDC = Invoke-RestMethod -Uri $baseUrl -Method Get -Headers $headers -ErrorAction Stop
            write-verbose "$dataDC"
            return $dataDC
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSDatacenter - Error retrieving Datacenter details: $_"
            return
        }
    }

}


# --- Horizon UAG related ---

function Get-HCSUAGDeployment {
    <#
    .SYNOPSIS
        Retrieves UAG deployment details.
    .DESCRIPTION
        Retrieves information about UAG deployments in the next-gen Horizon Cloud environment.
        When OrgId is not provided, it is automatically derived from the Access Token context.
        Use -UAGDeploymentId to retrieve a specific UAG, or omit it to retrieve all UAGs in the org.
        Use -Summary for a consolidated view of key UAG properties.
        Use -ExportFriendly with -Summary to return flat objects suitable for Export-Csv.
    .PARAMETER OrgId
        The long OrgId for the organization.
        If not provided, it is automatically derived from the Access Token context.
        Accepts pipeline input by property name.
    .PARAMETER UAGDeploymentId
        The unique identifier of a specific UAG deployment.
        If omitted, all UAG deployments for the org are returned.
        Accepts pipeline input by property name.
    .PARAMETER Summary
        Displays a consolidated summary of key UAG deployment properties including status,
        access type, deployment type, FQDNs, certificate, NTP, LB IPs, and more.
        Supports -ExportFriendly for CSV export. Compatible with -UAGDeploymentId.
    .PARAMETER ExportFriendly
        When used with -Summary, returns flat PSCustomObjects suitable for Export-Csv
        instead of formatted console output.
    .EXAMPLE
        Get-HCSUAGDeployment

        Returns all UAG deployments. OrgId is derived from the Access Token automatically.
    .EXAMPLE
        Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000

        Returns all UAG deployments for the specified org.
    .EXAMPLE
        Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -UAGDeploymentId abc-123

        Returns a specific UAG deployment.
    .EXAMPLE
        # Detailed summary for all UAGs
        Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary
    .EXAMPLE
        # Detailed summary for a specific UAG
        Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -UAGDeploymentId abc-123 -Summary
    .EXAMPLE
        # Export UAG summary to CSV
        Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "uag-summary.csv" -NoTypeInformation
    .EXAMPLE
        # Get UAG basic / limited details
        Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 | Select-Object Name, @{N="Deployment Type";E={$_.type}}, @{N="Environment";E={$_.providerLabel}}, status, @{N="UAG URL";E={$_.fqdn}}, @{N="UAG Cert Expiry";E={$_.sslCertificateTo.expiryDate}} | Format-Table -AutoSize
    .EXAMPLE
        # Get UAG health status
        $uag = Get-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000

        # Load Balancer status
        $uag.reportedProperties | Select-Object uagDeploymentId, reportedLoadBalancerDetails

        # Per-gateway health details
        $uag.reportedProperties.reportedGatewayDetails
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [ValidateNotNullOrEmpty()]
        [String]$OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [ValidateNotNullOrEmpty()]
        [String]$UAGDeploymentId,

        [Parameter(Mandatory = $false)]
        [switch]$Summary,

        [Parameter(Mandatory = $false)]
        [switch]$ExportFriendly
    )

    # Validate token
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Get-HCSUAGDeployment: Token expired. Renew using Get-HCSAccessToken and retry."
        return
    }
    Write-Verbose "Token is valid."

    # ExportFriendly requires Summary
    if ($ExportFriendly -and -not $Summary) {
        Write-Host -ForegroundColor Red "Get-HCSUAGDeployment: -ExportFriendly can only be used with -Summary."
        return
    }

    # Derive OrgId from token if not provided
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "Get-HCSUAGDeployment: OrgId not provided and could not be derived from token. Use -OrgId to specify one."
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    $baseUri = "https://cloud-sg.horizon.omnissa.com/admin/v2/uag-deployments"
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }

    # Build URI: single deployment or list
    if ($UAGDeploymentId) {
        $uri = "$baseUri/$UAGDeploymentId`?org_id=$OrgId"
    }
    else {
        $uri = "$baseUri`?org_id=$OrgId&size=200&sort=asc"
    }
    Write-Verbose "GET $uri"

    # Perform the API call
    try {
        $response = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers -ErrorAction Stop
        Write-Verbose "Response: $response"
        if ($response.PSObject.Properties.Name -contains "content") {
            $initial_data = $response.content
        }
        else {
            $initial_data = @($response)
        }
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSUAGDeployment: Unable to retrieve UAG details with the given parameters."
        Write-Host -ForegroundColor Red (($_ | Out-String).Trim())
        return
    }

    if (-not $Summary) {
        return $initial_data
    }

    # -Summary processing
    $summaryObjects = @(foreach ($data in $initial_data) {

        # Status (READY → "Ready", etc.)
        $uagStatus = if ($data.PSObject.Properties['status'] -and $data.status) {
            switch ($data.status) {
                "READY"       { "Ready" }
                "IN_PROGRESS" { "In Progress" }
                "FAILED"      { "Failed" }
                "DELETING"    { "Deleting" }
                default       { $data.status }
            }
        } else { "-" }

        # Access Type (UAG type: EXTERNAL, INTERNAL, INTERNAL_AND_EXTERNAL)
        $accessType = if ($data.PSObject.Properties['type'] -and $data.type) { $data.type } else { "-" }

        # Deployment Type: SOURCE_IP_AFFINITY → "Basic", anything else → "Advanced"
        $deploymentType = if ($data.PSObject.Properties['type'] -and $data.type -eq "SOURCE_IP_AFFINITY") { "Basic" } else { "Advanced" }

        # FQDNs
        $externalFqdn = if ($data.PSObject.Properties['fqdn'] -and $data.fqdn) { $data.fqdn } else { "-" }
        $internalFqdn = if ($data.PSObject.Properties['internalFqdn'] -and $data.internalFqdn) { $data.internalFqdn } else { "-" }

        # Blast TCP Port
        $blastPort = if ($data.PSObject.Properties['blastTcpPort'] -and $null -ne $data.blastTcpPort) { $data.blastTcpPort } else { "-" }

        # NTP Servers (join array as comma-separated string)
        $ntpServers = if ($data.PSObject.Properties['ntpServers'] -and $data.ntpServers) {
            ($data.ntpServers -join ", ")
        } else { "-" }

        # Certificate
        $certExpiry = if ($data.PSObject.Properties['sslCertificateTo'] -and $data.sslCertificateTo -and $data.sslCertificateTo.expiryDate) {
            $data.sslCertificateTo.expiryDate
        } else { "-" }
        $certType = if ($data.PSObject.Properties['sslCertificateTo'] -and $data.sslCertificateTo -and $data.sslCertificateTo.sslCertificateType) {
            $data.sslCertificateTo.sslCertificateType
        } else { "-" }

        # vmHub Name
        $vmHubName = if ($data.PSObject.Properties['hdc'] -and $data.hdc -and $data.hdc.vmHubName) { $data.hdc.vmHubName } else { "-" }

        # Number of Gateways
        $numGateways = if ($data.PSObject.Properties['numberOfGateways'] -and $null -ne $data.numberOfGateways) { $data.numberOfGateways } else { "-" }

        # Location
        $location = if ($data.PSObject.Properties['location'] -and $data.location) { $data.location } else { "-" }

        # Load Balancer IPs — loadBalancer may be an array (public/private) or a single object
        $publicLbIp  = "-"
        $privateLbIp = "-"
        if ($data.PSObject.Properties['loadBalancer'] -and $data.loadBalancer) {
            $lbList = @($data.loadBalancer)
            if ($lbList.Count -eq 1) {
                # Single LB — assign based on UAG access type
                if ($accessType -eq "INTERNAL") {
                    $privateLbIp = if ($lbList[0].PSObject.Properties['ipAddress'] -and $lbList[0].ipAddress) { $lbList[0].ipAddress } else { "-" }
                } else {
                    $publicLbIp  = if ($lbList[0].PSObject.Properties['ipAddress'] -and $lbList[0].ipAddress) { $lbList[0].ipAddress } else { "-" }
                }
            } else {
                # Multiple LBs — differentiate by type property (PUBLIC/PRIVATE or EXTERNAL/INTERNAL)
                $pubLb  = $lbList | Where-Object { $_.PSObject.Properties['type'] -and $_.type -match "PUBLIC|EXTERNAL" } | Select-Object -First 1
                $privLb = $lbList | Where-Object { $_.PSObject.Properties['type'] -and $_.type -match "PRIVATE|INTERNAL" } | Select-Object -First 1
                $publicLbIp  = if ($pubLb  -and $pubLb.PSObject.Properties['ipAddress'] -and $pubLb.ipAddress)   { $pubLb.ipAddress }   else { "-" }
                $privateLbIp = if ($privLb -and $privLb.PSObject.Properties['ipAddress'] -and $privLb.ipAddress) { $privLb.ipAddress } else { "-" }
            }
        }

        if ($ExportFriendly) {
            [PSCustomObject]@{
                Name              = $data.name
                Status            = $uagStatus
                "Access Type"     = $accessType
                "Deployment Type" = $deploymentType
                "External FQDN"   = $externalFqdn
                "Internal FQDN"   = $internalFqdn
                "Blast TCP Port"  = $blastPort
                "NTP Servers"     = $ntpServers
                "Cert Expiry"     = $certExpiry
                "Cert Type"       = $certType
                "vmHub Name"      = $vmHubName
                "Gateways"        = $numGateways
                Location          = $location
                "Public LB IP"    = $publicLbIp
                "Private LB IP"   = $privateLbIp
            }
        } else {
            # Console formatted output
            $sep = "-" * 65
            Write-Host -ForegroundColor Cyan "`n$sep"
            Write-Host -ForegroundColor Cyan "  UAG: $($data.name)"
            Write-Host -ForegroundColor Cyan "$sep"
            Write-Host ("  {0,-28} {1}" -f "Status:",            $uagStatus)
            Write-Host ("  {0,-28} {1}" -f "Access Type:",       $accessType)
            Write-Host ("  {0,-28} {1}" -f "Deployment Type:",   $deploymentType)
            Write-Host ("  {0,-28} {1}" -f "External FQDN:",     $externalFqdn)
            Write-Host ("  {0,-28} {1}" -f "Internal FQDN:",     $internalFqdn)
            Write-Host ("  {0,-28} {1}" -f "Blast TCP Port:",    $blastPort)
            Write-Host ("  {0,-28} {1}" -f "NTP Servers:",       $ntpServers)
            Write-Host ("  {0,-28} {1}" -f "Cert Expiry Date:",  $certExpiry)
            Write-Host ("  {0,-28} {1}" -f "Cert Type:",         $certType)
            Write-Host ("  {0,-28} {1}" -f "vmHub Name:",        $vmHubName)
            Write-Host ("  {0,-28} {1}" -f "Number of Gateways:",$numGateways)
            Write-Host ("  {0,-28} {1}" -f "Location:",          $location)
            Write-Host ("  {0,-28} {1}" -f "Public LB IP:",      $publicLbIp)
            Write-Host ("  {0,-28} {1}" -f "Private LB IP:",     $privateLbIp)
        }
    })

    if ($ExportFriendly) {
        return $summaryObjects
    }
}

function New-HCSUAGDeployment {
    <#
    .SYNOPSIS
        Creates a new UAG deployment in a next-gen Horizon Cloud org.
    .DESCRIPTION
        Creates a new UAG deployment with the provided parameters.
        If a JSON payload file is provided via -JsonFilePath, all other parameters are ignored.
        Otherwise, the following mandatory parameters are required:
            OrgId, UagName, UagType, DeploymentType, ProviderId, ManagementSubnet, VMSubnet, CertificateType, Certificate
        For EXTERNAL and INTERNAL_AND_EXTERNAL UAG types, DmzSubnet and ExternalFQDN are also required.
        For INTERNAL_AND_EXTERNAL, InternalFQDN is optional — it defaults to ExternalFQDN if omitted.
    .PARAMETER OrgId
        The long OrgId for the organization. If not provided, it is derived from the Access Token context.
    .PARAMETER UagName
        Name of the UAG deployment (max 64 characters).
    .PARAMETER Description
        Optional description for the UAG deployment. Defaults to empty string.
    .PARAMETER UagType
        UAG access type. Allowed values: EXTERNAL, INTERNAL, INTERNAL_AND_EXTERNAL.
    .PARAMETER DeploymentType
        Load balancer distribution mode.
        Basic    → SOURCE_IP_AFFINITY (session affinity by source IP)
        Advanced → ROUND_ROBIN (distribute sessions across gateways)
    .PARAMETER ProviderId
        Provider instance ID. Use Get-HCSProvider to retrieve valid IDs.
    .PARAMETER DmzSubnet
        DMZ subnet object (required for EXTERNAL and INTERNAL_AND_EXTERNAL UAG types).
        Use Get-HCSSubnets to retrieve: $dmz = Get-HCSSubnets ... | Where-Object { $_.id -match "dmz" }
    .PARAMETER ManagementSubnet
        Management subnet object (required for all UAG types).
        Use Get-HCSSubnets to retrieve: $mgmt = Get-HCSSubnets ... | Where-Object { $_.id -match "management" }
    .PARAMETER VMSubnet
        Desktop/VM subnet object (required for all UAG types).
        Use Get-HCSSubnets to retrieve: $vdi = Get-HCSSubnets ... | Where-Object { $_.id -match "vdi" }
    .PARAMETER ExternalFQDN
        External FQDN for the UAG. Required for EXTERNAL and INTERNAL_AND_EXTERNAL types.
    .PARAMETER InternalFQDN
        Internal FQDN for the UAG. Required for INTERNAL type. Optional for INTERNAL_AND_EXTERNAL
        (defaults to ExternalFQDN if not provided).
    .PARAMETER BlastPort
        Blast TCP port. Allowed values: 443. 8443 (default).
    .PARAMETER NumberOfGateways
        Number of UAG instances to deploy. Default is 2. Maximum is 10.
    .PARAMETER VMSku
        Azure VM SKU for UAG instances. Default is Standard_A4_v2.
    .PARAMETER CertificateType
        SSL certificate format. Allowed values: PEM, PFX.
    .PARAMETER Certificate
        SSL certificate content (Base64 string for PFX, or PEM-formatted string for PEM).
        For PEM format, refer to: https://docs.omnissa.com/bundle/UnifiedAccessGatewayDeployandConfigureV2406/page/ConvertCertificateFilestoOne-LinePEMFormat.html
    .PARAMETER CertficatePassword
        Certificate password. Required when CertificateType is PFX.
    .PARAMETER NtpServers
        Optional array of NTP server hostnames or IPs. Example: @("pool.ntp.org")
    .PARAMETER resourceTags
        Optional Azure resource tags as Key=Value strings. Example: @("Environment=Production", "Team=Platform")
    .PARAMETER ManualPublicIP
        Optional static public IP address to assign to the load balancer (use when a firewall owns the public IP).
    .PARAMETER proxyName
        Optional proxy configuration name.
    .PARAMETER proxyHost
        Optional proxy server hostname or IP.
    .PARAMETER proxyPort
        Optional proxy server port.
    .PARAMETER proxyType
        Optional proxy protocol. Allowed values: HTTP, HTTPS. Default is HTTP.
    .PARAMETER proxyCertificate
        Optional proxy trusted certificate.
    .PARAMETER JsonFilePath
        Path to a JSON file containing the full UAG deployment payload.
        When specified, all other parameters are ignored.
    .EXAMPLE
        # UAG creation from a JSON file
        New-HCSUAGDeployment -JsonFilePath "C:/temp/new-uag-01.json" -Verbose

    .EXAMPLE
        # External UAG with Advanced load balancing
        New-HCSUAGDeployment `
            -OrgId f9b98412-658b-45db-a06b-000000000000 `
            -UagName "Test-UAG-01" `
            -UagType EXTERNAL `
            -DeploymentType Advanced `
            -ProviderId 672a1e7xxxxxxx `
            -NumberOfGateways 2 `
            -BlastPort 8443 `
            -VMSku "Standard_A4_v2" `
            -ExternalFQDN "testuag.example.com" `
            -DmzSubnet $dmz `
            -ManagementSubnet $management `
            -VMSubnet $vdi `
            -CertificateType PEM `
            -Certificate $certificate `
            -NtpServers @("pool.ntp.org") `
            -Verbose

    .EXAMPLE
        # Internal + External UAG with Basic load balancing and resource tags
        New-HCSUAGDeployment `
            -OrgId f9b98412-658b-45db-a06b-000000000000 `
            -UagName "HorizonDaas-Entra-WestUS2" `
            -UagType INTERNAL_AND_EXTERNAL `
            -DeploymentType Basic `
            -ProviderId 697eff5dd5c0216ae7b0eedd `
            -ExternalFQDN "uag.example.com" `
            -DmzSubnet $dmz -ManagementSubnet $management -VMSubnet $vdi `
            -CertificateType PFX -Certificate $cert -CertficatePassword "Welcome1!" `
            -resourceTags @("Domain=example.com") `
            -Verbose
    #>

    [CmdletBinding()]
    param(

        [Parameter(Mandatory = $false, Position = 0, ParameterSetName = 'JsonInput')]
        [ValidateNotNullOrEmpty()]
        [String]$JsonFilePath,

        [Parameter(Mandatory = $false)]
        [string]$UagName,

        [Parameter(Mandatory = $false)]
        [string]$Description,

        [Parameter(Mandatory = $false)]
        [ValidateSet('EXTERNAL', 'INTERNAL', 'INTERNAL_AND_EXTERNAL')]
        [string]$UagType,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Basic', 'Advanced')]
        [string]$DeploymentType,

        [Parameter(Mandatory = $false)]
        [string]$ProviderId,

        [Parameter(Mandatory = $false)]
        [ValidateSet('PEM', 'PFX')]
        [string]$CertificateType,

        [Parameter(Mandatory = $false)]
        [string]$Certificate,

        [Parameter(Mandatory = $false)]
        [string]$CertficatePassword,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$DmzSubnet,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$ManagementSubnet,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$VMSubnet,

        [Parameter(Mandatory = $false)]
        [ValidateRange(2, 10)]
        [int]$NumberOfGateways = 2,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            if ($_ -match '^(?=.{1,253}$)(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,}$') { $true }
            else { Throw "The value '$_' is not a valid FQDN." }
        })]
        [string]$InternalFQDN,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            if ($_ -match '^(?=.{1,253}$)(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,}$') { $true }
            else { Throw "The value '$_' is not a valid FQDN." }
        })]
        [string]$ExternalFQDN,

        [Parameter(Mandatory = $false)]
        [ValidateSet('443', '8443')]
        [int]$BlastPort = 8443,

        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [Parameter(Mandatory = $false)]
        [string]$VMSku = "Standard_A4_v2",

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            if ($_ -match '^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$') { $true }
            else { Throw "The value '$_' is not a valid IP address." }
        })]
        [string]$ManualPublicIP,

        [Parameter(Mandatory = $false)]
        [String[]]$NtpServers = @(),

        [Parameter(Mandatory = $false)]
        [String[]]$resourceTags = @(),

        [Parameter(Mandatory = $false)]
        [string]$proxyName,

        [Parameter(Mandatory = $false)]
        [string]$proxyHost,

        [Parameter(Mandatory = $false)]
        [int]$proxyPort,

        [Parameter(Mandatory = $false)]
        [ValidateSet('HTTP', 'HTTPS')]
        [string]$proxyType = "HTTP",

        [Parameter(Mandatory = $false)]
        [string]$proxyCertificate
    )

    Process {
        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Validate token
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "Token expiry: $tokenExpiry"
        if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
            Write-Host -ForegroundColor Yellow "New-HCSUAGDeployment: Token expired. Renew using Get-HCSAccessToken and retry."
            return
        }
        Write-Verbose "Token is valid."

        # Derive OrgId from token if not provided
        if (-not $OrgId) {
            $OrgId = Get-HCSTokenContextName
            if (-not $OrgId) {
                Write-Host -ForegroundColor Red "New-HCSUAGDeployment: OrgId not provided and could not be derived from token. Use -OrgId to specify one."
                return
            }
            Write-Verbose "OrgId derived from token: $OrgId"
        }
        else {
            Write-Verbose "Using provided OrgId: $OrgId"
        }

        try {
            if ($JsonFilePath) {
                # JSON file path
                if (-not (Test-Path -Path $JsonFilePath)) {
                    Throw "The specified JSON file '$JsonFilePath' does not exist."
                }
                $payloadJson = Get-Content -Path $JsonFilePath -Raw | ConvertFrom-Json | ConvertTo-Json -Depth 10
                Write-Verbose "JSON payload: $payloadJson"
            }
            else {
                # --- Mandatory parameter validation ---
                $requiredCommon = @('UagName', 'UagType', 'DeploymentType', 'ProviderId', 'ManagementSubnet', 'VMSubnet', 'CertificateType', 'Certificate')
                $missing = $requiredCommon | Where-Object { -not $PSBoundParameters.ContainsKey($_) }
                if ($missing) {
                    Write-Host -ForegroundColor Red "New-HCSUAGDeployment: Missing mandatory parameters: $($missing -join ', ')"
                    return
                }

                # FQDN & subnet rules per UagType
                if ($UagType -eq "INTERNAL") {
                    if ($PSBoundParameters.ContainsKey('DmzSubnet') -or $PSBoundParameters.ContainsKey('ExternalFQDN')) {
                        Write-Host -ForegroundColor Red "New-HCSUAGDeployment: UagType INTERNAL does not accept -DmzSubnet or -ExternalFQDN."
                        return
                    }
                    if (-not $PSBoundParameters.ContainsKey('InternalFQDN')) {
                        Write-Host -ForegroundColor Red "New-HCSUAGDeployment: UagType INTERNAL requires -InternalFQDN."
                        return
                    }
                }
                elseif ($UagType -eq "EXTERNAL") {
                    if ($PSBoundParameters.ContainsKey('InternalFQDN')) {
                        Write-Host -ForegroundColor Red "New-HCSUAGDeployment: UagType EXTERNAL does not accept -InternalFQDN."
                        return
                    }
                    if (-not $PSBoundParameters.ContainsKey('ExternalFQDN') -or -not $PSBoundParameters.ContainsKey('DmzSubnet')) {
                        Write-Host -ForegroundColor Red "New-HCSUAGDeployment: UagType EXTERNAL requires -ExternalFQDN and -DmzSubnet."
                        return
                    }
                }
                elseif ($UagType -eq "INTERNAL_AND_EXTERNAL") {
                    if (-not $PSBoundParameters.ContainsKey('ExternalFQDN') -and -not $PSBoundParameters.ContainsKey('InternalFQDN')) {
                        Write-Host -ForegroundColor Red "New-HCSUAGDeployment: UagType INTERNAL_AND_EXTERNAL requires at least -ExternalFQDN or -InternalFQDN."
                        return
                    }
                    if (-not $PSBoundParameters.ContainsKey('DmzSubnet')) {
                        Write-Host -ForegroundColor Red "New-HCSUAGDeployment: UagType INTERNAL_AND_EXTERNAL requires -DmzSubnet."
                        return
                    }
                    # Mirror FQDNs if one is omitted
                    if (-not $PSBoundParameters.ContainsKey('InternalFQDN')) {
                        $InternalFQDN = $ExternalFQDN
                        Write-Verbose "INTERNAL_AND_EXTERNAL: InternalFQDN defaulted to ExternalFQDN ($InternalFQDN)"
                    }
                    elseif (-not $PSBoundParameters.ContainsKey('ExternalFQDN')) {
                        $ExternalFQDN = $InternalFQDN
                        Write-Verbose "INTERNAL_AND_EXTERNAL: ExternalFQDN defaulted to InternalFQDN ($ExternalFQDN)"
                    }
                }

                # Map DeploymentType to API value
                $lbLoadDistributionType = switch ($DeploymentType) {
                    'Basic'    { 'SOURCE_IP_AFFINITY' }
                    'Advanced' { 'ROUND_ROBIN' }
                }
                Write-Verbose "DeploymentType '$DeploymentType' → lbLoadDistributionType '$lbLoadDistributionType'"

                # Validate ProviderId
                $ProviderIdCheck = Get-HCSProvider -OrgId $OrgId -ProviderId $ProviderId
                Write-Verbose "Provider check: $ProviderIdCheck"
                if ($ProviderId -ne $ProviderIdCheck.id) {
                    Write-Host -ForegroundColor Red "New-HCSUAGDeployment: ProviderId '$ProviderId' not found. Use Get-HCSProvider to retrieve valid IDs."
                    return
                }

                # Resolve VMSku from API
                try {
                    $VmsizeSkuJson = Get-HCSAzureVmSkus -OrgId $OrgId -ProviderId $ProviderId -VmSize $VMSku
                    Write-Verbose "VMSku details: $VmsizeSkuJson"
                    if ($VmsizeSkuJson.id -ne $VMSku) {
                        Write-Host -ForegroundColor Red "New-HCSUAGDeployment: VMSku '$VMSku' not found. Use Get-HCSAzureVmSkus to retrieve valid SKUs."
                        return
                    }
                }
                catch {
                    Write-Host -ForegroundColor Red "New-HCSUAGDeployment: Unable to retrieve VMSku details for '$VMSku': $_"
                    return
                }

                # Convert subnets to hashtables
                $managementSubnetHash = @{ kind = $ManagementSubnet.kind; id = $ManagementSubnet.id; data = $ManagementSubnet.data }
                $vmSubnetHash         = @{ kind = $VMSubnet.kind;         id = $VMSubnet.id;         data = $VMSubnet.data }
                Write-Verbose "Management Subnet: $($managementSubnetHash | ConvertTo-Json -Compress)"
                Write-Verbose "Desktop Subnet:    $($vmSubnetHash | ConvertTo-Json -Compress)"

                if ($PSBoundParameters.ContainsKey('DmzSubnet')) {
                    $dmzSubnetHash = @{ kind = $DmzSubnet.kind; id = $DmzSubnet.id; data = $DmzSubnet.data }
                    Write-Verbose "DMZ Subnet: $($dmzSubnetHash | ConvertTo-Json -Compress)"
                }

                # Trim UAG name to 64 characters
                $uagNameTrim = $UagName.Substring(0, [System.Math]::Min(64, $UagName.Length))
                Write-Verbose "UAG name (trimmed): $uagNameTrim"

                # Resource Tags
                $resourceTagsHash = @{}
                if ($resourceTags -and $resourceTags.Count -gt 0) {
                    foreach ($tag in $resourceTags) {
                        $parts = $tag -split '=', 2
                        if ($parts.Count -eq 2) {
                            $resourceTagsHash[$parts[0].Trim()] = $parts[1].Trim()
                        }
                        else {
                            Write-Host -ForegroundColor Yellow "New-HCSUAGDeployment: Skipping invalid tag '$tag' (expected format: Key=Value)"
                        }
                    }
                }
                Write-Verbose "Resource Tags: $($resourceTagsHash | ConvertTo-Json -Compress)"

                # Certificate — normalize line endings for PEM
                $updatedCert = $Certificate -replace '\\n', "`n"
                Write-Verbose "Certificate prepared."

                # Build common payload
                $commonPayload = @{
                    cluster                = @{ min = $NumberOfGateways; max = $NumberOfGateways }
                    name                   = $uagNameTrim
                    description            = if ($Description) { $Description } else { "" }
                    orgId                  = $OrgId
                    providerInstanceId     = $ProviderId
                    numberOfGateways       = $NumberOfGateways
                    type                   = $UagType
                    lbLoadDistributionType = $lbLoadDistributionType
                    blastTcpPort           = "$BlastPort"
                    resourceTags           = $resourceTagsHash
                }

                # NTP Servers
                if ($NtpServers -and $NtpServers.Count -gt 0) {
                    $commonPayload.ntpServers = $NtpServers
                    Write-Verbose "NTP Servers: $($NtpServers -join ', ')"
                }

                # Infrastructure block per UagType
                if ($UagType -eq "INTERNAL") {
                    $commonPayload.fqdn = $InternalFQDN
                    $commonPayload.infrastructure = @{
                        managementNetwork = $managementSubnetHash
                        desktopNetwork    = $vmSubnetHash
                        vmSkus            = $VmsizeSkuJson
                    }
                }
                elseif ($UagType -eq "EXTERNAL") {
                    $commonPayload.fqdn = $ExternalFQDN
                    $commonPayload.infrastructure = @{
                        dmzNetwork        = $dmzSubnetHash
                        managementNetwork = $managementSubnetHash
                        desktopNetwork    = $vmSubnetHash
                        vmSkus            = $VmsizeSkuJson
                    }
                }
                elseif ($UagType -eq "INTERNAL_AND_EXTERNAL") {
                    $commonPayload.fqdn         = $ExternalFQDN
                    $commonPayload.internalFqdn = $InternalFQDN
                    $commonPayload.infrastructure = @{
                        dmzNetwork        = $dmzSubnetHash
                        managementNetwork = $managementSubnetHash
                        desktopNetwork    = $vmSubnetHash
                        vmSkus            = $VmsizeSkuJson
                    }
                }

                # SSL Certificate
                if ($CertificateType -eq "PEM") {
                    $commonPayload.sslCertificate = @{
                        data = @{ certificate = $updatedCert; certificatePassword = "" }
                        type = "PEM"
                    }
                }
                elseif ($CertificateType -eq "PFX") {
                    $commonPayload.sslCertificate = @{
                        data = @{ certificate = $updatedCert; certificatePassword = $CertficatePassword }
                        type = "PFX"
                    }
                }

                # Manual Public IP
                if ($ManualPublicIP) {
                    $commonPayload.customIpConfiguration = @{
                        customIpType         = "STATIC_IP_ADDRESS"
                        assignToLoadBalancer = $false
                        ipDetails            = @{ address = $ManualPublicIP }
                    }
                }

                # Proxy
                if ($PSBoundParameters.ContainsKey('proxyHost') -or $PSBoundParameters.ContainsKey('proxyName')) {
                    $commonPayload.proxyConfiguration = @{
                        enabled   = $true
                        proxyName = $proxyName
                        proxyHost = $proxyHost
                        proxyPort = $proxyPort
                        proxyType = $proxyType
                    }
                    if ($PSBoundParameters.ContainsKey('proxyCertificate')) {
                        $commonPayload.proxyConfiguration.trustedCertificate = $proxyCertificate
                    }
                }

                $payloadJson = $commonPayload | ConvertTo-Json -Depth 20
                Write-Verbose "Final Payload JSON: $payloadJson"
            }
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "New-HCSUAGDeployment: Payload construction failed for '$UagName'."
            Write-Host -ForegroundColor Red ($_ | Out-String)
            return
        }

        try {
            $urlUag = "https://cloud-sg.horizon.omnissa.com/admin/v2/uag-deployments"
            $dataCreateUag = Invoke-WebRequest -Uri $urlUag -Method POST -Headers $headers -Body $payloadJson -ErrorAction Stop

            if ($dataCreateUag.StatusCode -eq 201) {
                Write-Host -ForegroundColor Green "New-HCSUAGDeployment: UAG '$UagName' creation request accepted."
                return ($dataCreateUag.Content | ConvertFrom-Json)
            }
            else {
                Write-Host -ForegroundColor Red "New-HCSUAGDeployment: UAG creation failed for '$UagName'."
                Write-Host ($dataCreateUag | Out-String)
            }
        }
        catch {
            Write-Host -ForegroundColor Red "New-HCSUAGDeployment: Error creating UAG '$UagName': $_"
        }
    }
}

function Get-HCSUAGCertificateValidation {

    <#
    .SYNOPSIS
        Validates a certificate file (PEM or PFX) for expiration and trust chain.
    .DESCRIPTION
        The Get-HCSUAGCertificateValidation function checks the validity of a certificate file, either in PEM or PFX format. 
        It verifies if the certificate is expired and attempts to build a trust chain to ensure it is trusted. 
        The function supports options to skip revocation checks, operate in offline mode, and return detailed information.
    .PARAMETER Path
        The file path to the certificate (PEM or PFX) to be validated. This parameter is mandatory.
    .PARAMETER Password
        (Optional) The password for the PFX file, if applicable. This should be provided as a SecureString.
    .PARAMETER SkipRevocationCheck
        (Switch) If set, the function will skip revocation checks during the trust chain validation.
    .PARAMETER Offline
        (Switch) If set, the function will operate in offline mode, avoiding any network checks.
    .PARAMETER Detailed
        (Switch) If set, the function will return a detailed object with validation results and certificate properties.
    .EXAMPLE
        # Validate a PEM certificate file
        Get-HCSUAGCertificateValidation -Path "C:\path\to\certificate.pem" -Detailed    
        # Validate a PFX certificate file with password
        $securePassword = ConvertTo-SecureString "yourpassword" -AsPlainText -Force
        Get-HCSUAGCertificateValidation -Path "C:\path\to\certificate.pfx" -Password $securePassword -Detailed
    .NOTES
        The function requires .NET's X509Certificate2 class for certificate handling.
        On non-Windows systems, PFX files require the password to be provided as a plain text string.
        The function automatically detects revocation-only failures and can fallback to offline mode if necessary.
        The function returns either a boolean indicating validity or a detailed object based on the Detailed switch.    

    #>    

    [CmdletBinding(DefaultParameterSetName="ByPath")]
    param (
        [Parameter(Mandatory = $true, ParameterSetName="ByPath")]
        [string]$Path,

        [Parameter(Mandatory = $true, ParameterSetName="ByCert")]
        [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

        [Parameter(Mandatory = $true, ParameterSetName="ByPem")]
        [string[]]$PemString,

        [Parameter(Mandatory = $false)]
        [System.Security.SecureString]$Password,

        [switch]$SkipRevocationCheck,
        [switch]$Offline,
        [switch]$Detailed
    )

    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $cert = $null
    $allCerts = @()

    try {
        switch ($PSCmdlet.ParameterSetName) {
            "ByCert" {
                $cert = $Certificate
                $allCerts = @($cert)
            }
            "ByPath" {
                if (-not (Test-Path -Path $Path -PathType Leaf)) {
                    throw "Get-CertificateValidation - Certificate file not found at path: $Path"
                }

                $ext = [System.IO.Path]::GetExtension($Path).ToLower()

                if ($ext -eq ".pfx" -or $ext -eq ".p12") {
                    if (-not $Password) {
                        throw "Get-CertificateValidation - Password is required for PFX files."
                    }
                    $plainPassword = [System.Net.NetworkCredential]::new("", $Password).Password

                    if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) {
                            # Any Windows host (Desktop or Core): old way still works
                            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
                            $cert.Import($Path, $plainPassword, 'Exportable,PersistKeySet')
                    }   else {
                            # Cross-platform: use constructor directly
                            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($Path, $plainPassword)
                    }

                    $allCerts = @($cert)
                }
                elseif ($ext -eq ".pem" -or $ext -eq ".crt" -or $ext -eq ".cer") {
                    # parse PEM directly
                    $PemString = Get-Content -Path $Path -Raw
                    $certBlocks = ($PemString -split "-----END CERTIFICATE-----") |
                                  Where-Object { $_ -match "-----BEGIN CERTIFICATE-----" } |
                                  ForEach-Object { ($_ + "`n-----END CERTIFICATE-----").Trim() }

                    if (-not $certBlocks -or $certBlocks.Count -eq 0) {
                        throw "No valid PEM certificate blocks found."
                    }

                    foreach ($block in $certBlocks) {
                        if ($PSVersionTable.PSEdition -eq "Core") {
                            $allCerts += [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($block)
                        }
                        else {
                            $pem = ($block -replace '-----BEGIN CERTIFICATE-----','' `
                                            -replace '-----END CERTIFICATE-----','' `
                                            -replace '\s+','').Trim()
                            $bytes = [Convert]::FromBase64String($pem)
                            $allCerts += New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($bytes)
                        }
                    }

                    $cert = $allCerts[0]
                    if ($allCerts.Count -gt 1) {
                        foreach ($extra in $allCerts[1..($allCerts.Count-1)]) {
                            $null = $chain.ChainPolicy.ExtraStore.Add($extra)
                        }
                    }
                }
                else { throw "Unsupported certificate file extension: $ext" }
            }
            "ByPem" {
                $allCerts = @()
                $certBlocks = ($PemString -split "-----END CERTIFICATE-----") |
                              Where-Object { $_ -match "-----BEGIN CERTIFICATE-----" } |
                              ForEach-Object { ($_ + "`n-----END CERTIFICATE-----").Trim() }

                if (-not $certBlocks -or $certBlocks.Count -eq 0) {
                    throw "No valid PEM certificate blocks found."
                }

                foreach ($block in $certBlocks) {
                    if ($PSVersionTable.PSEdition -eq "Core") {
                        $allCerts += [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($block)
                    }
                    else {
                        $pem = ($block -replace '-----BEGIN CERTIFICATE-----','' `
                                        -replace '-----END CERTIFICATE-----','' `
                                        -replace '\s+','').Trim()
                        $bytes = [Convert]::FromBase64String($pem)
                        $allCerts += New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($bytes)
                    }
                }

                $cert = $allCerts[0]
                if ($allCerts.Count -gt 1) {
                    foreach ($extra in $allCerts[1..($allCerts.Count-1)]) {
                        $null = $chain.ChainPolicy.ExtraStore.Add($extra)
                    }
                }
            }
        }

        # Expiration check
        if ($cert.NotAfter -lt (Get-Date)) {
            $errorMsg = "Certificate expired on $($cert.NotAfter)"
            if ($Detailed) {
                return [PSCustomObject]@{
                    IsValid        = $false
                    Error          = $errorMsg
                    Subject        = $cert.Subject
                    ExpirationDate = $cert.NotAfter
                }
            }
            return $false
        }

        # Revocation policy
        if ($Offline) {
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            $chain.ChainPolicy.VerificationFlags = "AllowUnknownCertificateAuthority"
        }
        elseif ($SkipRevocationCheck) {
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
        }

        $isChainValid = $chain.Build($cert)

        if (-not $isChainValid -and -not $Offline) {
            $statuses = $chain.ChainStatus | ForEach-Object { $_.Status }
            if ($statuses -contains "RevocationStatusUnknown") {
                $isChainValid = $true
                $Offline = $true
            }
        }

        $statusMessage = if ($isChainValid) {
            if ($Offline) { "Valid (Offline mode)" }
            elseif ($SkipRevocationCheck) { "Valid (Revocation check skipped)" }
            else { "Valid" }
        }
        else {
            ($chain.ChainStatus | ForEach-Object { $_.Status }) -join ', '
        }

        if ($Detailed) {
            $chainDetails = @()
            foreach ($c in $allCerts) {
                $chainDetails += [PSCustomObject]@{
                    Subject        = $c.Subject
                    Issuer         = $c.Issuer
                    Thumbprint     = $c.Thumbprint
                    NotBefore      = $c.NotBefore
                    ExpirationDate = $c.NotAfter
                }
            }

            return [PSCustomObject]@{
                IsValid = $isChainValid
                Status  = $statusMessage
                Chain   = $chainDetails
            }
        }

        return $isChainValid
    }
    catch {
        if ($Detailed) {
            return [PSCustomObject]@{
                IsValid = $false
                Error   = $_.Exception.Message
            }
        }
        return $false
    }


}

function Set-HCSUAGDeployment {
    <#
    .SYNOPSIS
        Updates an existing UAG deployment.
    .DESCRIPTION
        Updates one or more properties of an existing UAG deployment via PATCH.
        Supports pipeline input from Get-HCSUAGDeployment (use -UAGDeploymentId to ensure a single object is returned).
        Can also be called directly by providing -OrgId and -Id.
        At least one updatable parameter must be specified.
        Certificate is validated using Get-HCSUAGCertificateValidation before patching.
    .PARAMETER OrgId
        The OrgId of the organization. Accepts pipeline input from Get-HCSUAGDeployment.
        If not provided directly, it is derived from the token context.
    .PARAMETER Id
        The unique UAG deployment ID. Accepts pipeline input from Get-HCSUAGDeployment.
        Use Get-HCSUAGDeployment to retrieve valid IDs.
    .PARAMETER Name
        New display name for the UAG deployment.
    .PARAMETER Description
        New description for the UAG deployment.
    .PARAMETER UagType
        UAG access type to update. Allowed values: EXTERNAL, INTERNAL, INTERNAL_AND_EXTERNAL.
    .PARAMETER NumberOfGateways
        Updated number of UAG gateway instances. Valid range: 2–10.
    .PARAMETER InternalFQDN
        New internal FQDN. Not valid when UagType is EXTERNAL.
    .PARAMETER ExternalFQDN
        New external FQDN (maps to API field 'fqdn'). Not valid when UagType is INTERNAL.
    .PARAMETER BlastPort
        Blast TCP port. Allowed values: 443, 8443.
    .PARAMETER NtpServers
        One or more NTP server hostnames or IPs. Pass an empty array @() to clear NTP settings.
        Example: @("pool.ntp.org", "time.windows.com")
    .PARAMETER CertificateType
        SSL certificate format. Allowed values: PEM, PFX. Requires -CertificatePath.
    .PARAMETER CertificatePath
        Path to the certificate file (PEM or PFX). Required when -CertificateType is specified.
    .PARAMETER CertficatePassword
        SecureString password for PFX certificates.
        Usage: $secpasswd = ConvertTo-SecureString "yourpassword" -AsPlainText -Force
    .PARAMETER VMSku
        Updated Azure VM SKU for UAG instances. Requires -ProviderId for validation.
    .PARAMETER ProviderId
        Provider instance ID. Required when -VMSku is specified (used to validate the SKU).
    .EXAMPLE
        # Update UAG name via pipeline
        Get-HCSUAGDeployment -UAGDeploymentId abc-123 | Set-HCSUAGDeployment -Name "New-UAG-Name"

    .EXAMPLE
        # Update description directly
        Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -Description "Updated description"

    .EXAMPLE
        # Update certificate (PFX)
        $pwd = ConvertTo-SecureString "CertPassword" -AsPlainText -Force
        Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -CertificateType PFX -CertificatePath "C:\certs\uag.pfx" -CertficatePassword $pwd

    .EXAMPLE
        # Update NTP servers
        Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -NtpServers @("pool.ntp.org")

    .EXAMPLE
        # Clear NTP servers
        Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -NtpServers @()

    .EXAMPLE
        # Update blast port and number of gateways
        Set-HCSUAGDeployment -OrgId f9b98412-658b-45db-a06b-000000000000 -Id abc-123 -BlastPort 443 -NumberOfGateways 3
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$Id,

        [Parameter(Mandatory = $false)]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [string]$Description,

        [Parameter(Mandatory = $false)]
        [ValidateSet('EXTERNAL', 'INTERNAL', 'INTERNAL_AND_EXTERNAL')]
        [string]$UagType,

        [Parameter(Mandatory = $false)]
        [ValidateRange(2, 10)]
        [int]$NumberOfGateways,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            if ($_ -match '^(?=.{1,253}$)(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,}$') { $true }
            else { Throw "The value '$_' is not a valid FQDN." }
        })]
        [string]$InternalFQDN,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            if ($_ -match '^(?=.{1,253}$)(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,}$') { $true }
            else { Throw "The value '$_' is not a valid FQDN." }
        })]
        [string]$ExternalFQDN,

        [Parameter(Mandatory = $false)]
        [ValidateSet('443', '8443')]
        [int]$BlastPort,

        [Parameter(Mandatory = $false)]
        [String[]]$NtpServers,

        [Parameter(Mandatory = $false)]
        [ValidateSet('PEM', 'PFX')]
        [string]$CertificateType,

        [Parameter(Mandatory = $false)]
        [string]$CertificatePath,

        [Parameter(Mandatory = $false)]
        [SecureString]$CertficatePassword,

        [Parameter(Mandatory = $false)]
        [string]$VMSku,

        [Parameter(Mandatory = $false)]
        [string]$ProviderId
    )

    process {

        # Validate token
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "Token expiry: $tokenExpiry"
        if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
            Write-Host -ForegroundColor Yellow "Set-HCSUAGDeployment: Token expired. Renew using Get-HCSAccessToken and retry."
            return
        }
        Write-Verbose "Token is valid."

        # Derive OrgId from token if not provided
        if (-not $OrgId) {
            $OrgId = Get-HCSTokenContextName
            if (-not $OrgId) {
                Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: OrgId not provided and could not be derived from token. Use -OrgId to specify one."
                return
            }
            Write-Verbose "OrgId derived from token: $OrgId"
        }
        else {
            Write-Verbose "Using provided OrgId: $OrgId"
        }

        # Validate Id
        if (-not $Id) {
            Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: -Id is required. Use Get-HCSUAGDeployment to retrieve the UAG deployment ID."
            return
        }

        # Ensure at least one updatable parameter is provided
        $updatableParams = @('Name','Description','UagType','NumberOfGateways','InternalFQDN','ExternalFQDN','BlastPort','NtpServers','CertificateType','VMSku')
        $hasUpdate = $updatableParams | Where-Object { $PSBoundParameters.ContainsKey($_) }
        if (-not $hasUpdate) {
            Write-Host -ForegroundColor Yellow "Set-HCSUAGDeployment: No update parameters specified. Provide at least one of: $($updatableParams -join ', ')"
            return
        }

        Write-Verbose "Updating parameters: $($PSBoundParameters.Keys -join ', ')"

        # FQDN / UagType cross-validation
        if ($PSBoundParameters.ContainsKey('UagType')) {
            if ($UagType -eq "INTERNAL" -and $PSBoundParameters.ContainsKey('ExternalFQDN')) {
                Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: UagType INTERNAL does not accept -ExternalFQDN."
                return
            }
            if ($UagType -eq "EXTERNAL" -and $PSBoundParameters.ContainsKey('InternalFQDN')) {
                Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: UagType EXTERNAL does not accept -InternalFQDN."
                return
            }
        }

        # Certificate parameter cross-validation
        if ($PSBoundParameters.ContainsKey('CertificateType') -and -not $PSBoundParameters.ContainsKey('CertificatePath')) {
            Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: -CertificatePath is required when -CertificateType is specified."
            return
        }
        if ($PSBoundParameters.ContainsKey('CertificatePath') -and -not $PSBoundParameters.ContainsKey('CertificateType')) {
            Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: -CertificateType is required when -CertificatePath is specified."
            return
        }
        if ($PSBoundParameters.ContainsKey('CertificateType')) {
            if ($CertificateType -eq "PEM" -and $PSBoundParameters.ContainsKey('CertficatePassword')) {
                Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: -CertficatePassword is not required for PEM certificates."
                return
            }
            if ($CertificateType -eq "PFX" -and -not $PSBoundParameters.ContainsKey('CertficatePassword')) {
                Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: -CertficatePassword is required for PFX certificates."
                return
            }
        }

        # VMSku validation (requires ProviderId)
        $VmsizeSkuJson = $null
        if ($PSBoundParameters.ContainsKey('VMSku')) {
            if (-not $PSBoundParameters.ContainsKey('ProviderId')) {
                Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: -ProviderId is required when updating -VMSku."
                return
            }
            try {
                $VmsizeSkuJson = Get-HCSAzureVmSkus -OrgId $OrgId -ProviderId $ProviderId -VmSize $VMSku
                Write-Verbose "VMSku details: $VmsizeSkuJson"
                if ($VmsizeSkuJson.id -ne $VMSku) {
                    Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: VMSku '$VMSku' not found. Use Get-HCSAzureVmSkus to retrieve valid SKUs."
                    return
                }
            }
            catch {
                Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: Unable to retrieve VMSku details for '$VMSku': $_"
                return
            }
        }

        # Certificate validation and content loading
        $certContent  = $null
        $decryptPass  = $null
        if ($PSBoundParameters.ContainsKey('CertificateType')) {
            if ($CertificateType -eq "PEM") {
                $certContent = Get-Content -Path $CertificatePath -Raw
                Write-Verbose "PEM certificate loaded."
                $certBlocks = ($certContent -split "-----END CERTIFICATE-----") |
                    Where-Object { $_ -match "-----BEGIN CERTIFICATE-----" } |
                    ForEach-Object { ($_ + "`n-----END CERTIFICATE-----").Trim() }
                Write-Verbose "Certificate blocks extracted: $($certBlocks.Count)"
                $certValidation = Get-HCSUAGCertificateValidation -PemString $certBlocks
                Write-Verbose "PEM validation result: $certValidation"
                if ($certValidation -eq $false) {
                    Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: PEM certificate validation failed. Check the certificate and retry."
                    return
                }
            }
            elseif ($CertificateType -eq "PFX") {
                $contentBytes = [System.IO.File]::ReadAllBytes($CertificatePath)
                $certContent  = [System.Convert]::ToBase64String($contentBytes)
                Write-Verbose "PFX certificate read and converted to Base64."
                $certValidation = Get-HCSUAGCertificateValidation -Path $CertificatePath -Password $CertficatePassword
                Write-Verbose "PFX validation result: $certValidation"
                if ($certValidation -eq $false) {
                    Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: PFX certificate validation failed. Check the certificate and retry."
                    return
                }
                $decryptPass = ConvertFrom-SecureString $CertficatePassword -AsPlainText
                Write-Verbose "PFX password decrypted for payload."
            }
        }

        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Build payload
        $commonPayload = @{}

        if ($PSBoundParameters.ContainsKey('Name'))             { $commonPayload.name             = $Name;             Write-Verbose "Name → $Name" }
        if ($PSBoundParameters.ContainsKey('Description'))      { $commonPayload.description      = $Description;      Write-Verbose "Description → $Description" }
        if ($PSBoundParameters.ContainsKey('UagType'))          { $commonPayload.type             = $UagType;          Write-Verbose "UagType → $UagType" }
        if ($PSBoundParameters.ContainsKey('NumberOfGateways')) { $commonPayload.numberOfGateways = $NumberOfGateways; Write-Verbose "NumberOfGateways → $NumberOfGateways" }
        if ($PSBoundParameters.ContainsKey('BlastPort'))        { $commonPayload.blastTcpPort     = "$BlastPort";      Write-Verbose "BlastPort → $BlastPort" }
        if ($PSBoundParameters.ContainsKey('InternalFQDN'))     { $commonPayload.internalFqdn     = $InternalFQDN;     Write-Verbose "InternalFQDN → $InternalFQDN" }
        if ($PSBoundParameters.ContainsKey('ExternalFQDN'))     { $commonPayload.fqdn             = $ExternalFQDN;     Write-Verbose "ExternalFQDN (fqdn) → $ExternalFQDN" }

        if ($PSBoundParameters.ContainsKey('NtpServers')) {
            if ($NtpServers.Count -eq 0) {
                $commonPayload.ntpServers = @()
                Write-Verbose "NtpServers → [] (clearing)"
            }
            else {
                $commonPayload.ntpServers = $NtpServers
                Write-Verbose "NtpServers → $($NtpServers -join ', ')"
            }
        }

        if ($PSBoundParameters.ContainsKey('CertificateType')) {
            $commonPayload.sslCertificate = @{
                data = @{
                    certificate         = $certContent
                    certificatePassword = if ($CertificateType -eq "PFX") { $decryptPass } else { "" }
                }
                type = $CertificateType
            }
            Write-Verbose "Certificate → $CertificateType"
        }

        if ($PSBoundParameters.ContainsKey('VMSku') -and $VmsizeSkuJson) {
            $commonPayload.infrastructure = @{ vmSkus = $VmsizeSkuJson }
            Write-Verbose "VMSku → $VMSku"
        }

        $payloadJson = $commonPayload | ConvertTo-Json -Depth 20
        Write-Verbose "Final Payload JSON: $payloadJson"

        # PATCH call
        try {
            $uagUpdateUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/uag-deployments/$Id`?org_id=$OrgId"
            Write-Verbose "PATCH $uagUpdateUrl"
            $result = Invoke-RestMethod -Uri $uagUpdateUrl -Method PATCH -Headers $headers -Body $payloadJson -ErrorAction Stop
            Write-Host -ForegroundColor Green "Set-HCSUAGDeployment: UAG '$Id' updated successfully."
            Write-Verbose "Response: $result"
            return $result
        }
        catch {
            Write-Host -ForegroundColor Red "Set-HCSUAGDeployment: Error updating UAG '$Id': $_"
        }
    }
}


# -- Azure Infra related cmdlets --

function Get-HCSNetworks {
    <#
    .SYNOPSIS
        Gets VNET details of a specirfic provider 
    .DESCRIPTION
        Get-HCSNetworks cmdlet returns all azure networks (VNET) associated to specific provider.
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER Environment
        Environment Parameter accepts azure or view or vsphere or aws or gcp or nutanix or WINDOWS_365
    .PARAMETER ProviderId
        Every provider name is associated with a unique ID, and this information can be retrieved from the Get-HCSProvider cmdlet.
    .PARAMETER Preffered
        The parameter accepts a boolean value of $true or $false as input. When set to $true, the output will include only the networks that have been selected in the provider.   
    .EXAMPLE
        Get-HCSNetworks -OrgId f9b98412-658b-45db-a06b-000000000000 -Environment azure -ProviderId 60009e8c0e2493ed4bf600 -Preffered $true
    .EXAMPLE
        Get-HCSNetworks -OrgId f9b98412-658b-45db-a06b-000000000000 -Environment azure -ProviderId 60009e8c0e2493ed4bf600 -Preffered $false
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]        
        [Alias('ProviderId')]
        [String]$ProviderInstanceId,
        

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$ProviderName,
        [System.Boolean]$Preffered,
        [String]$Environment = "azure"
    )

    # Set Authorization Headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    } 
    Write-Verbose "Token is valid"

    # Convert Environment to Lowercase
    try {
        $Environment = $Environment.ToLower()
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSNetworks: Unable to convert the Environment info to lowercase"
        Write-Host ($_ | Out-String)
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Determine Base URL
     if ($Preffered -eq $true) {
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/providers/$Environment/instances/$ProviderInstanceId/preferences/networks?org_id=$OrgId"
        Write-Verbose $baseUrl
    }
    else {
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/providers/$Environment/instances/$ProviderInstanceId/networks?org_id=$OrgId&size=200&sort=asc"
        Write-Verbose $baseUrl
    }

    # Try to Fetch the Data
    try {
        $response = (Invoke-RestMethod -Uri $baseUrl -Method Get -Headers $headers -ErrorAction Stop)
        Write-Verbose $response
        if ($Preffered -eq $false) { return $response.content } else { return $response }
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSNetworks: Unable to fetch network details"
        Write-Host ($_ | Out-String)
        return
    }
}

function Get-HCSSubnets {
    <#
    .SYNOPSIS
        Gets Subnets information of a vnet 
    .DESCRIPTION
        Get-HCSSubnets cmdlet returns subnets details for a provided VnetId.
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER Environment
        Environment Parameter accepts azure or view or vsphere or aws or gcp or nutanix or WINDOWS_365
    .PARAMETER ProviderId
        Every provider name is associated with a unique ID, and this information can be retrieved from the Get-HCSProvider cmdlet.
    .PARAMETER VnetId
        vnet id can be retrieved from Get-HCSNetworks   
    .EXAMPLE
        Get-HCSSubnets -OrgId f9b98412-658b-45db-a06b-000000000000 -Environment azure -ProviderId 60009e8c0e2493ed4bf600 -VnetId ""
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,
    
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [Alias('ProviderId')]
        [String]$ProviderInstanceId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$VnetId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$ProviderName,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]        
        [String]$Environment = "azure"
    )

    # Convert Environment to Lowercase
    try {
        $Environment = $Environment.ToLower()
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSSubnets: Unable to convert the Environment info to lowercase"
        Write-Host ($_ | Out-String)
        return
    }

    # Set Authorization Headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Subnet info from the Azure for the above provider instanse
    try {
        $subnetData = (Invoke-RestMethod -Uri $("https://cloud-sg.horizon.omnissa.com/admin/v2/providers/$Environment/instances/$ProviderInstanceId/networks/subnets?network_id=$VnetId&OrgId=$OrgId&size=200&sort=asc") -Method Get -Headers $headers -ErrorAction Stop).content
        return $subnetData    
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSSubnets: Unable fetch Network Details "
        Write-Host ($_ | Out-String)
        return
    }


}

function Get-HCSAzureVmSkus {
    <#
    .SYNOPSIS
        Retrieves the Supported Azure VM SKUs details for a specific Provider.
    .DESCRIPTION
        Retrieves the Supported Azure VM SKUs details for a specific Provider.
        This information will be needed in various places like creating a new pool and etc
    .PARAMETER OrgId
        Long OrgId of the organization.
    .PARAMETER ProviderInstanceId
        Provide the Edge provider id
    .PARAMETER VmSize
        Provide the VMSize to retrieve the details. Example : Standard_D16s_v4
    .EXAMPLE
        # Retrieves all the vmSKU's supported in next-gen and also provides the information if a specific SKU not available for pool creation 
        Get-HCSAzureVmSkus -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId 6450e940000cd2d3ded

        # Retrieves the details for a specific SKU
        Get-HCSAzureVmSkus -OrgId f9b98412-658b-45db-a06b-000000000000 -ProviderInstanceId 6450e94c5d91f671cd2d3ded -VmSize Standard_A4_v2
    #>
    param (
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [Alias('ProviderId')]
        [String]$ProviderInstanceId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [ValidatePattern("[Standard][_][0-9a-z]")]
        [String]$VmSize
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
        'Content-Type'  = "application/json"
    }

    # Token validation
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    try {
        # Construct the base URL
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/providers/azure/instances/$ProviderInstanceId/compute-vm-skus?org_id=$OrgId&sort=desc&size=1000"
        
        # Check if VmSize is provided
        if ($VmSize) {
            $urlSpecificVmSku = "$baseUrl&search=name%20%24eq%20$VmSize"
            $dataSpecificVmSku = Get-RetrieveByPage -url $urlSpecificVmSku -Method GET
            Write-Verbose $dataSpecificVmSku

            if ($dataSpecificVmSku.id -eq $VmSize) {
                return $dataSpecificVmSku
            }
            else {
                Write-Host -ForegroundColor Yellow "Get-HCSAzureVmSkus: Provided VM Size doesn't exist, please recheck and try again"
            }
        }
        else {
            $dataAllVmSkus = Get-RetrieveByPage -url $baseUrl -Method GET
            return $dataAllVmSkus
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAzureVmSkus: Unable to retrieve Azure VM Skus info"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSAzureDiskSkus { 
    <#
        .SYNOPSIS
            Retrieves the Supported Azure Disk SKUs details for a specific Provider.
        .DESCRIPTION
            Retrieves the Supported Azure VM Disk SKUs details for a specific Provider.
            This information will be needed in various places like creating a new pool and etc
        .PARAMETER OrgId
            Long OrgId of the organization.
        .PARAMETER providerId
            Provide the Edge provider id
        .PARAMETER VmSize
            Provide the VMSize to retrieve the supported Disk SKUIdetails. Example : Standard_D16s_v4
        .EXAMPLE
            # Retrieves the Disk SKU details for a specific VM SKU
            Get-HCSAvAppsShortcuts -OrgId f9b98412-658b-45db-a06b-000000000000 -providerId 6450e94c5d90001cd2d3ded -VmSize Standard_A4_v2
        #>
    param (
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$providerId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [ValidatePattern("[Standard][_][0-9a-z]")]
        [String]$VmSize
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
        'Content-Type'  = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Retrieve VM SKU capabilities
    $vmSku = Get-HCSAzureVmSkus -OrgId $OrgId -providerId $providerId -VmSize $VmSize

    try {
        # Determine URL based on capabilities
        $premiumFlag = if ($vmSku.data.capabilities) { "true" } else { "false" }
        $urlDiskSkus = "https://cloud-sg.horizon.omnissa.com/admin/v2/providers/azure/instances/$providerId/disk-skus?org_id=$OrgId&include_premium=$premiumFlag&sort=desc&size=1000"

        # Retrieve Disk SKUs based on VM capabilities
        $dataAllDiskSkus = Get-RetrieveByPage -url $urlDiskSkus -Method GET
        return $dataAllDiskSkus
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAzureDiskSkus: Unable to retrieve Disk Skus information for the specified VM Size"
        Write-Host $_.Exception.Message
    }
}

# -- Identity Provider related cmdlets --

function Get-HCSIdentityProvider {
    <#
    .SYNOPSIS
        Retrieves Identity provider details of a specific org
    .DESCRIPTION
        The Get-HCSIdentityProvider cmdlet is utilized to retrieve information about the Identity provider configured in next-gen . 
        When the Get-HCSIdentityProvider cmdlet is used with OrgID
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .EXAMPLE
        Get-HCSIdentityProvider -OrgId f9b98412-658b-45db-a06b-000000000000
    #>
    [CmdletBinding(DefaultParameterSetName = 'OrgId')]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ParameterSetName = 'OrgId')]
        [String]$OrgId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Construct base URL
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/auth/v1/admin/org-idp-map?org_id=$OrgId"

    # Fetch images based on parameters
    try {
        return (Invoke-RestMethod -Uri $baseUrl -Method Get -Headers $headers -ErrorAction Stop)
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSIdentityProvider: Error retrieving IDP details, Please check the OrgId"
        Write-Host $_.Exception.Message
    }
}

# -- Entitlement related cmdlets --

function New-HCSEntitlement {
    <#
        .SYNOPSIS
            Creates new entitlments.
        .DESCRIPTION
            Creates new entitlments. Entitlments can be added to poolGroups or per desktop/application or appVolumes
            OrgId & PoolGroupId's are mandatory to get the infromation
        .PARAMETER OrgId
            Long OrgId of the organization.
        .PARAMETER poolGroupId
            Provide the poolGroup id.
            PoolGroupId can be found using "Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000| select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}}"
        .PARAMETER userId
            Enter the userId to add the enitlement
            userId can be found using "Get-HCSUsers -orgId f9b98412-658b-45db-a06b-000000000000 -userName user01"
        .PARAMETER groupId
            Enter the groupId to add the enitlement
            groupId can be found using "Get-HCSGroups -orgId f9b98412-658b-45db-a06b-000000000000"
        .EXAMPLE
            # Create new  eititlements 
                New-HCSEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -userId 680xxx-42xxb-4xxc-bxx0a-3xfbxxxx3xb5
                
                New-HCSEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -groupId 002x1xxa-c5x9-4x12-xxx-fxxxx8xxdxx4

                New-HCSEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -userId 680xxx-42xxb-4xxc-bxx0a-3xfbxxxx3xb5 -groupId 002x1xxa-c5x9-4x12-xxx-fxxxx8xxdxx4

    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [string]$poolGroupId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$userId,
        [string]$groupId
    )
    
    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    Write-Verbose $tokenexpiry
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Check if Mandatory parameters are provided
    if (-not ($PSBoundParameters.ContainsKey('userId') -or $PSBoundParameters.ContainsKey('groupId'))) {
        Write-Host -ForegroundColor Red "New-HCSEntitlement: Mandatory parameters missing - provide one of userId or groupId"
        return
    }

    # Resource Details Hash 
    $resourceDetailsHash = @{poolId = $poolGroupId; launchId = $poolGroupId }

    #construct json
    $commonPayload = @{
        orgId           = $OrgId
        poolIds         = @($poolGroupId)
        resourceDetails = @( $resourceDetailsHash )
    }

    if ($userId -and !$groupId) {
        $commonPayload.userIds = @($userId)
    }
    elseif ($groupId -and !$userId) {
        $commonPayload.groupIds = @($groupId)
    }
    elseif ($userId -and $groupId) {
        $commonPayload.userIds = @($userId)
        $commonPayload.groupIds = @($groupId)
    }
    else {
        Write-Host -ForegroundColor Red "New-HCSEntitlement: provide one of userId or groupId"
    }
    $payloadJson = $commonPayload | ConvertTo-Json -Depth 4
    Write-Verbose "Final Payload JSON: $payloadJson"

            
    try {
        $urlEntitlement = "https://cloud-sg.horizon.omnissa.com/portal/v3/entitlements"
        Write-Verbose "(Invoke-RestMethod -Uri $urlEntitlement -Method POST -Headers $headers -Body $payloadJson -ErrorAction Stop)"
        $dataEntitlement = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/portal/v3/entitlements' -Method 'POST' -Headers $headers -body $payloadJson
        return $dataEntitlement
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "New-HCSEntitlement: Entitlement Creation Request for $poolGroupId failed"
        Write-Host -ForegroundColor Red ($_ | Out-String)
        return
    }


}

function Remove-HCSEntitlement {
    <#
        .SYNOPSIS
            Removes HCS entitlments.
        .DESCRIPTION
            Removes HCS entitlments. Remove the entitlement for a specific user or group from a poolGroup
            OrgId & EntitlementId's are mandatory 
        .PARAMETER OrgId
            Long OrgId of the organization.
        .PARAMETER entitlementId
            Provide the entitlementId. This parameter accepts one entitlement removal at a time 
            entitlementId can be found using " Get-HCSEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd | select entitlementId,entitlementType,id,name,domainName | ft "
        .EXAMPLE
            # Remove the eititlement 
                Remove-HCSEntitlement -orgId f9b98412-658b-45db-a06b-000000000000 -entitlementId 672bxxxxxx4exxd 

    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [string]$entitlementId

    )

    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    Write-Verbose $tokenexpiry
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    try {
        $urlDeleteEN = "https://cloud-sg.horizon.omnissa.com/portal/v3/entitlements/$entitlementId" + "?" + "org_id=$OrgId"
        $deleteResponse = (Invoke-WebRequest -Uri $urlDeleteEN -Method DELETE -Headers $headers -ErrorAction Stop)
        write-Verbose $deleteResponse

        if ($deleteResponse.StatusCode -eq "204") {
            Write-Host "Remove-HCSEntitlement: Deletion request for Entitlement with id $entitlementId is accepted"
        }
        else {
            Write-Host -ForegroundColor Red "Remove-HCSEntitlement: Deletion request for Entitlement with id $entitlementId is failed"
            Write-Host ($_ | Out-String)
            return
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Remove-HCSEntitlement: Entitlement Deletion failed"
        Write-Host ($_ | Out-String)
        return
    }


}

function Get-HCSEntitlements {
    <#
        .SYNOPSIS
            Retrieves the per PoolGroup entitlments.
        .DESCRIPTION
            Retrieves the per PoolGroup entitlments.
            OrgId & PoolGroupId's are mandatory to get the infromation
        .PARAMETER OrgId
            Long OrgId of the organization.
        .PARAMETER poolGroupId
            Provide the poolGroup id
        .PARAMETER appIdentifier
            It's am optional parameter , used to find published apps on demand with app volumes
        .EXAMPLE
            # Retrieves the eititlements 
                Get-HCSEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd

                Get-HCSEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd | Select entitlementId,entitlementType,Name,Id,DomainName,TotalDesktops,TotalApplications | ft -AutoSize
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$orgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('id')]
        [string]$poolGroupId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$appIdentifier,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$appGroupId
    )
    
    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    Write-Verbose $tokenexpiry
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Helper function to perform GraphQL requests
    function Invoke-GraphQLRequest {
        param (
            [string]$body,
            [int]$pageCount
        )

        $dataArray = @()
        $pageNumber = 0

        # Loop for handling multiple pages
        do {
            $pagedBody = $body -replace 'page: `"\d+`"', "page: `"$pageNumber`""
            $responseGraphQL = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $pagedBody -ErrorAction Stop
            Write-Verbose "Invoke-GraphQLRequest response is $responseGraphQL"
            $dataArray += $responseGraphQL.data.horizonSessions.content
            $pageCount--
            $pageNumber++
        } while ($pageCount -gt 0)

        return $dataArray
        Write-Verbose "multiple pages response - $dataArray"
    }

    # Construct GraphQL query body
    if ($appIdentifier) {
        $GraphQLBody = "{`"query`":`"query HorizonPoolEntitlements {`\n    horizonPoolEntitlements(`\n        poolId: `\`"$poolGroupId`\`"`\n        appIdentifier: `\`"$appIdentifier`\`"`\n        orgId: `\`"$orgId`\`"`\n        page: 0`\n        size: 1000`\n    ) {`\n        orgId`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            orgId`\n            location`\n            entitlementId`\n            entitlementType`\n            id`\n            name`\n            domainName`\n            totalDesktops`\n            totalApplications`\n            poolIds`\n            assignmentType`\n        }`\n    }`\n}`",`"variables`":{}}"

    }
    elseif ($appGroupId) {
        $GraphQLBody = "{`"query`":`"query HorizonPoolEntitlements {`\n    horizonPoolEntitlements(`\n        poolId: `\`"$poolGroupId`\`"`\n        appGroupId: `\`"$appGroupId`\`"`\n        orgId: `\`"$orgId`\`"`\n        size: 1000`\n    ) {`\n        orgId`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            orgId`\n            location`\n            entitlementId`\n            entitlementType`\n            id`\n            name`\n            domainName`\n            totalDesktops`\n            totalApplications`\n            poolIds`\n            assignmentType`\n        }`\n    }`\n}`\n`",`"variables`":{}}"
    }
    else {
        $GraphQLBody = "{`"query`":`"query HorizonPoolEntitlements {`\n    horizonPoolEntitlements(`\n        poolId: `\`"$poolGroupId`\`"`\n        orgId: `\`"$orgId`\`"`\n        page: 0`\n        size: 1000`\n    ) {`\n        orgId`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            orgId`\n            location`\n            entitlementId`\n            entitlementType`\n            id`\n            name`\n            domainName`\n            totalDesktops`\n            totalApplications`\n            poolIds`\n            assignmentType`\n        }`\n    }`\n}`",`"variables`":{}}"
    }
    Write-Verbose $GraphQLBody

    try {
        $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody -ErrorAction Stop
        $pageCount = $response.data.horizonPoolEntitlements.totalPages
        Write-Verbose "GraphQL API response in try statement - $response"

        if ($pageCount -eq 1) {
            return $response.data.horizonPoolEntitlements.content
        }
        elseif ($pageCount -eq 0) {
            Write-Verbose "Response is null - please check the PoolGroupId & appIdentifier information"
            return $response.data.horizonPoolEntitlements.content
        }
        else {
            return Invoke-GraphQLRequest -body $GraphQLBody -pageCount $pageCount
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Error retrieving Entitlement details: $_"
    }
}

# -- Users and Groups --
function Get-HCSUsers {
    <#
    .SYNOPSIS
        Retrieves the user information from the associated identity provider (Azure Entra / WorkSpace ONE). 
    .DESCRIPTION
        Get-HCSUsers cmdlet retrieves information of users synced to associated identity provider (Azure Entra / WorkSpace ONE)
        When the cmdlet is executed with the OrgId, it retrieves all the users synchronized to the identity provider.    
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER domain
        It's an optional parmeter , Please provide fully qualified domain name Ex: hcsops.com 
    .PARAMETER userName
        It's an optional parmeter , please provide Username to filter the output
    .PARAMETER firstName
        It's an optional parmeter , Once FirstName is provider output data filter out based on the FirstName
    .PARAMETER lastName
        It's an optional parmeter , Once LastName is provider output data filter out based on the LastName
    .PARAMETER userId
        It's an optional parmeter , Once userId is provider output data filter out based on the userId
    .EXAMPLE
        Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000 
    .EXAMPLE
        Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -domain hcsops.com
    .EXAMPLE
        Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000  -UserName John

        Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -domain hcsops.com -UserName John
    .EXAMPLE
        Get-HCSUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -UserId axx59xxxx2-2xx6d-4cxx-a095-18xxxxrb0fb4    
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$orgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$userName,
        [string]$firstName,
        [string]$lastName,
        [string]$domain,
        [string]$userId
    )

    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
        'Accept'        = "*/*";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }



    # Ensure only one identifier parameter is provided
    $providedParams = @(@($userName, $firstName, $lastName, $userId) | Where-Object { $_ -ne $null -and $_ -ne '' })
    Write-Verbose " Provided Parameters : $providedParams"
    Write-Verbose " Provider Parameters count : $($providedParams.Count) "
    if (($providedParams).Count -gt 1) {
        Write-Host -ForegroundColor Yellow "Please provide only one parameter among userName, firstName, lastName, and userId."
        return
    }

    # Generate JSON payload for the request body
    $commonPayload = @{}
    if ($userName) {
        $commonPayload.userName = $userName
    }
    elseif ($firstName) {
        $commonPayload.firstName = $firstName
    }
    elseif ($lastName) {
        $commonPayload.lastName = $lastName
    }
    elseif ($userId) {
        $commonPayload.userIds = @($userId)
    }

    # Add domain if provided
    if ($domain) {
        $commonPayload.domain = $domain
    }

    # Convert the payload to JSON
    $payloadJson = $commonPayload | ConvertTo-Json -Depth 4
    Write-Verbose "JSON Payload: $payloadJson"

    # Make the REST API call
    try {
        $uri = "https://cloud-sg.horizon.omnissa.com/auth/v2/admin/users/search?org_id=$orgId"
        Write-Verbose "POST URL: $uri"
        $userDetails = Invoke-RestMethod -Uri $uri -Method Post -Headers $headers -Body $payloadJson -ErrorAction Stop
        return $userDetails.users
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSUsers: Error while retrieving user details"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSGroups {
    <#
    .SYNOPSIS
        Retrieves the user information from the associated identity provider (Azure Entra / WorkSpace ONE). 
    .DESCRIPTION
        Get-HCSGroups cmdlet retrieves information of users synced to associated identity provider (Azure Entra / WorkSpace ONE)
        When the cmdlet is executed with the OrgId, it retrieves all the users synchronized to the identity provider.    
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER groupName
        It's an optional parmeter , Please provide groupName
    .PARAMETER groupId
        It's an optional parmeter , please provide groupId
    .PARAMETER onPremSid
        It's an optional parmeter , please provide onPremSid
    .EXAMPLE
        Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000 
    .EXAMPLE
        Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000 -groupName John
        
        Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000 -groupId John
    .EXAMPLE
        Get-HCSGroups -OrgId f9b98412-658b-45db-a06b-000000000000 -onPremSid axx59xxxx2-2xx6d-4cxx-a095-18xxxxrb0fb4    
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$orgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$groupName,
        [string]$groupId,
        [string]$onPremSid
    )

    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
        'Accept'        = "*/*";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Ensure only one identifier parameter is provided
    $providedParams = @(@($groupName, $groupId, $onPremSid) | Where-Object { $_ -ne $null -and $_ -ne '' })
    Write-Verbose " Provided Parameters : $providedParams"
    Write-Verbose " Provider Parameters count : $($providedParams.Count) "
    if ($providedParams.count -gt 1) {
        Write-Host -ForegroundColor Yellow "Please provide only one parameter among groupName, groupId and onPremSid."
        return
    }

    # Generate JSON payload for the request body
    $commonPayload = @{}
    if ($groupName) {
        $commonPayload.displayName = $groupName
    }
    elseif ($groupId) {
        $commonPayload.groupIds = @($groupId)
    }
    elseif ($onPremSid) {
        $commonPayload.onPremSid = $onPremSid
    }

    # Convert the payload to JSON
    $payloadJson = $commonPayload | ConvertTo-Json -Depth 4
    Write-Verbose "JSON Payload: $payloadJson"

    # Make the REST API call
    try {
        $uri = "https://cloud-sg.horizon.omnissa.com/auth/v2/admin/groups/search?org_id=$orgId"
        Write-Verbose "POST URL: $uri"
        $userDetails = Invoke-RestMethod -Uri $uri -Method Post -Headers $headers -Body $payloadJson -ErrorAction Stop
        return $userDetails.groups
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSGroups: Error while retrieving user details"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSGroupUsers {
    <#
    .SYNOPSIS
        Retrieves the users who are part of a specific group synced to the Identity provider. 
    .DESCRIPTION
       Get-HCSGroupUsers cmdlet retrieves users list who are part of a group synchronized with the Identity provider..   
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER groupId
        Please provide the groupId, which can be retrieved from Get-HCSGroups.
    .EXAMPLE
        Get-HCSGroupUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -groupIdId 691c3dx8-7c9c-442e-b282-be117v71646
    .EXAMPLE
        Get-HCSGroupUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -groupIdId 691c3dx8-7c9c-442e-b282-be117v71646 -transitive $true
    .EXAMPLE
        Get-HCSGroupUsers -OrgId f9b98412-658b-45db-a06b-000000000000 -groupIdId 691c3dx8-7c9c-442e-b282-be117v71646 -transitive $false
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [Alias('ProviderId')]
        [string]$ProviderInstanceId,

        [ValidateNotNullOrEmpty()]
        [Parameter( Mandatory = $true)]
        [String]$groupId,

        [ValidateNotNullOrEmpty()]
        [Parameter( Mandatory = $false)]
        [String]$transitive
    )
    
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 'Accept' = "*/*";
    }
    #check token validity
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currenttime = (Get-Date).AddMinutes(5)
    if ($currenttime -lt $tokenexpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        $string_err = $_ | Out-String
        Write-Host -ForegroundColor Red $string_err
        break
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    if ($PSBoundParameters.ContainsKey('OrgId') -and $PSBoundParameters.ContainsKey('groupId')) {
        if ($transitive -eq $true) {
            try {
                $dataUGT = (Invoke-RestMethod -Uri $("https://cloud.vmwarehorizon.com/auth/v1/admin/groups/$groupId/users?org_id=$OrgId&transitive=true") -Method Get -Headers $headers -ErrorAction Stop).users
                return $dataUGT
            }
            catch {
                Write-Host -ForegroundColor Red -BackgroundColor Black " Get-HCSGroupUsers: Error while retriving users details with given search parameters "
                $string_err = $_ | Out-String
                Write-Host -ForegroundColor Red $string_err
                Break
            }
        }
        elseif ($transitive -eq $false) {
            try {
                $dataUGT = (Invoke-RestMethod -Uri $("https://cloud.vmwarehorizon.com/auth/v1/admin/groups/$groupId/users?org_id=$OrgId&transitive=false") -Method Get -Headers $headers -ErrorAction Stop).users
                return $dataUGT
            }
            catch {
                Write-Host -ForegroundColor Red -BackgroundColor Black " Get-HCSGroupUsers: Error while retriving users details with given search parameters "
                $string_err = $_ | Out-String
                Write-Host -ForegroundColor Red $string_err
                Break
            }
        }
        else {
            try {
                $dataUGT = (Invoke-RestMethod -Uri $("https://cloud.vmwarehorizon.com/auth/v1/admin/groups/$groupId/users?org_id=$OrgId") -Method Get -Headers $headers -ErrorAction Stop).users
                return $dataUGT
            }
            catch {
                Write-Host -ForegroundColor Red -BackgroundColor Black " Get-HCSGroupUsers: Error while retriving users details with given search parameters "
                $string_err = $_ | Out-String
                Write-Host -ForegroundColor Red $string_err
                Break
            }
        }
    }
    else {
        try {
            $dataUGT = (Invoke-RestMethod -Uri $("https://cloud.vmwarehorizon.com/auth/v1/admin/groups/$groupId/users?org_id=$OrgId") -Method Get -Headers $headers -ErrorAction Stop).users
            return $dataUGT
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black " Get-HCSGroupUsers: Error while retriving users details with given search parameters "
            $string_err = $_ | Out-String
            Write-Host -ForegroundColor Red $string_err
            Break
        }
    }  
}

function Get-HCSUserGroups {
    <#
    .SYNOPSIS
        Retrieves the user information from the associated identity provider. 
    .DESCRIPTION
       Get-HCSUserGroups cmdlet retrieves the associated user groups' details from the linked identity provider.   
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER UserId
        Please provide UserId ,can be retrieved from Get-HCSUsers
    .EXAMPLE
        Get-HCSUserGroups -OrgId f9b98412-658b-45db-a06b-000000000000 -UserId a8667622-216d-4v1a-a095-188ndd4rb0f54
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter( Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter( Mandatory = $true)]
        [String]$UserId
    )    
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 'Accept' = "*/*";
    }
    #check token validity
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currenttime = (Get-Date).AddMinutes(5)
    if ($currenttime -lt $tokenexpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        break
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    if ($PSBoundParameters.ContainsKey('OrgId') -and $PSBoundParameters.ContainsKey('UserId')) {
        try {
            $dataUGT = (Invoke-RestMethod -Uri $("https://cloud.vmwarehorizon.com/auth/v1/admin/user/$UserId/groups?org_id=$OrgId") -Method Get -Headers $headers -ErrorAction Stop).groups
            return $dataUGT
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSUserGroups: Error while retriving nested Users details with given search parameters "
            $string_err = $_ | Out-String
            Write-Host -ForegroundColor Red $string_err
            Break
        }
         
    }
    else {
        try {
            $dataUGF = (Invoke-RestMethod -Uri $("https://cloud.vmwarehorizon.com/auth/v1/admin/user/$UserId/groups?org_id=$OrgId") -Method Get -Headers $headers -ErrorAction Stop).groups
            return $dataUGF
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSUserGroups: Error while retriving nested Users details with given search parameters "
            $string_err = $_ | Out-String
            Write-Host -ForegroundColor Red $string_err
            break
        }
    }    
}

# -- Sites  --

function Set-HCSSite {
    <#  
        .SYNOPSIS  
            Updates the Edge with a site mapping 
        .DESCRIPTION  
            Updates the Edge with a site mapping . 
            This cmdlet helps to associate a site with existing edge.
            if the Edge is already tied with a site - this cmdlet will fail 
        .PARAMETER SiteId
            provide the SiteId -> Get-HCSSite will help you with sites information
        .PARAMETER EdgeDeploymentId
            provide the EdgeId -> get-HCSEdge will help with Edge Deployment Id 
    #>

    param(

        [Parameter(Mandatory = $true)]
        [string]$OrgId,

        [Parameter(Mandatory = $true)]
        [string]$SiteId,

        [Parameter(Mandatory = $true)]
        [string]$EdgeDeploymentId
    )

    process {

        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "$tokenExpiry"
        if ((Get-Date).AddMinutes(5) -lt $tokenExpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        # Put call to update the Edge to Site mapping 
        try {
            $edgeSiteMapUrl = "https://cloud-sg.horizon.omnissa.com/portal/v2/sites/$SiteId/edge/$EdgeDeploymentId" + "?" + "org_id=$OrgId"
            Write-Verbose "Site map URL - $edgeSiteMapUrl"
            $dataSiteMapping = Invoke-RestMethod -Uri $edgeSiteMapUrl -Method PUT -Headers $headers -ErrorAction Stop
            Write-Verbose "Site mapping results - $dataSiteMapping"
            return $dataSiteMapping
        }
        catch {
            Write-Host -ForegroundColor Red "Set-HCSSite - Error Update Sitemapping : $_"
        }
    }
    
}

function New-HCSSite {
    <#  
        .SYNOPSIS  
            Creates a New Site with provided parameters in next-gen Org  
        .DESCRIPTION  
            sites associate a user or user group with a specific site. Assign home sites to manage resources for end-user connection requests.
        .PARAMETER OrgId  
            The long OrgId for the organization. Please copy and input the OrgId into this parameter.  
        .PARAMETER SiteName
            Name of the Site
        .PARAMETER Description
            Optional parameter - add a description to the site
    #>

    param(

        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [Parameter(Mandatory = $true)]
        [string]$SiteName,

        [Parameter(Mandatory = $false)]
        [string]$Description = ""
    )

    process {

        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "$tokenExpiry"
        if ((Get-Date).AddMinutes(5) -lt $tokenExpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        # If OrgId not provided, try to extract from token context_name
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            }
        }
        elseif ($OrgId) {
            Write-Verbose "Using provided OrgId: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }


        # Payload Json Creation
        $siteCreatehash = @{
            name        = $SiteName;
            orgId       = $OrgId
            description = $Description
        }
        $payloadJson = $siteCreatehash | ConvertTo-Json -Depth 4
        Write-Verbose "Site Creation payload - $payloadJson"

        try {
            $siteCreateUrl = "https://cloud-sg.horizon.omnissa.com/portal/v2/sites"
            $dataCreateSite = Invoke-RestMethod -Uri $siteCreateUrl -Method POST -Headers $headers -Body $payloadJson -ErrorAction Stop
            return $dataCreateSite

        }
        catch {
            Write-Host -ForegroundColor Red "New-HCSSite - Error creating Site: $_"
        }
    }

}

function Get-HCSUserVMAssignment {
    param (

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [string]$UserId,
        [string]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [switch]$ExternalVMs
    )


    # Ensure access token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    
    if ($currentTime -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired. Renew the token using Get-HCSAccessToken and run the command again."
        return
    }
    else {
        Write-Verbose "Token is valid"
    }
    

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Check UserId is valid
    if($UserId){
        try {
            $UserIdExistsCheck = (Get-HCSUsers -OrgId $OrgId -UserId $UserId).id
            Write-Verbose "User Details - $UserIdExistsCheck"
            if ($UserId -ne $UserIdExistsCheck) {
                Write-Host -ForegroundColor Red "Get-HCSUserVMAssignment: $UserId not found"
                return
            }
            Write-Verbose "$UserId is Valid"
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSUserVMAssignment: Error retrieving $UserId details"
            Write-Host ($_ | Out-String)
            return
        }
    }
    else {
        Write-Host -ForegroundColor Red "Get-HCSUserVMAssignment: $UserId isn't provided"
        return
    }

    $ExternalVMsQuery = if ($ExternalVMs.IsPresent) { 'true' } else { 'false' }

    try {
        $url = "https://cloud-sg.horizon.omnissa.com/portal/v2/sessions/entitled-users/$UserId/vms" + "?org_id=$OrgId&include_external_vms=$ExternalVMsQuery"
        $data = (Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop)
        Write-Verbose "VM Assignment details - $data "
        return $data
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSUserVMAssignment: Error retrieving VM assignments for $UserId"
        Write-Host ($_ | Out-String)
        return
    }
}

# -- User Sessions --

function Stop-HCSUserSession {
    <#
    .SYNOPSIS
        Log-off the usersession either connected / dis-connected
    .DESCRIPTION
        This cmdlet helps in Log-off the user session
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER PoolId
        Please provide the poolid for a specific pool
    .PARAMETER VMId
        Please provide the VMName
    .PARAMETER UserId
        Please provide the UserId for the specific user session
    .PARAMETER SessionType
        Optional parameter - Provide the session type, Allowed values are "DESKTOP" or "APPLICATION"
    .PARAMETER DspecId
        Optional parameter - Provide the DspecId for the specific user session
    .PARAMETER AgentSessionGuid
        Optional parameter - Provide the AgentSessionGuid for the specific user session
    .EXAMPLE
        Stop-HCSUserSession -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 66a2334g33xxxx -VMId "vdi001"
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$VMId,
        [String]$UserId,
        [String]$PoolId,
        

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [ValidateSet('DESKTOP', 'APPLICATION')]
        [String]$SessionType,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$DspecId,
        [String]$AgentSessionGuid

    )

    # Ensure access token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    
    if ($currentTime -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired. Renew the token using Get-HCSAccessToken and run the command again."
        return
    }
    else {
        Write-Verbose "Token is valid"
    }
    

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
        'Content-Type'  = "application/json"
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Check if PoolId exists in the OrgId
    if ($PoolId) {
        try {
            $PoolIdExistsCheck = (Get-HCSPool -OrgId $OrgId -PoolId $PoolId).id
            Write-Verbose "Pool Details - $PoolIdExistsCheck"
            if ($PoolId -ne $PoolIdExistsCheck) {
                Write-Host -ForegroundColor Red "Stop-HCSUserSession: $PoolId not found"
                return
            }
        }
        catch {
            Write-Host -ForegroundColor Red "Stop-HCSUserSession: Error retrieving Pool - $PoolId details"
            Write-Host ($_ | Out-String)
            return
        }
    }
    else {
        Write-Host -ForegroundColor Red "Stop-HCSUserSession: PoolId isn't provided"
        return
    }
    
    # Check UserId is valid
    if($UserId){
        try {
            $UserIdExistsCheck = (Get-HCSUsers -OrgId $OrgId -UserId $UserId).id
            Write-Verbose "User Details - $UserIdExistsCheck"
            if ($UserId -ne $UserIdExistsCheck) {
                Write-Host -ForegroundColor Red "Stop-HCSUserSession: $UserId not found"
                return
            }
        }
        catch {
            Write-Host -ForegroundColor Red "Stop-HCSUserSession: Error retrieving $UserId details"
            Write-Host ($_ | Out-String)
            return
        }
    }
    else {
        Write-Host -ForegroundColor Red "Stop-HCSUserSession: $UserId isn't provided"
        return
    }


    # Check if the VM exists and is valid
    try {
        $urlVMInfo = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$PoolId/vms/$VMId" + "?" + "org_id=$OrgId"
        $dataVMInfo = (Invoke-RestMethod -Uri $urlVMInfo -Method Get -Headers $headers -ErrorAction Stop)
        Write-Verbose "VM Details - $dataVMInfo"
        if ($VMId -ne $dataVMInfo.id) {
            Write-Host -ForegroundColor Red "Stop-HCSUserSession: Invalid $VMId"
            return
        }

        Write-Verbose "$VMId is Valid"
    }
    catch {
        Write-Host -ForegroundColor Red "Stop-HCSUserSession: Unable to find VM, please check $VMId"
        Write-Host ($_ | Out-String)
        return
    }

    # Get the Session Type & AgentSessionGuid
    $userSessionsDetails = Get-HCSUserVMAssignment -UserId $UserId -OrgId $OrgId
    if($userSessionsDetails.vmId -contains $VMId){ 
        $VmSessionDetails = $userSessionsDetails | Where-Object { $_.vmId -eq $VMId }
        Write-Verbose "Session Details - $VmSessionDetails"
        $SessionType = $VmSessionDetails.sessionType
        $AgentSessionGuid = $VmSessionDetails.agentSessionGuid
        $DspecId = $VmSessionDetails.dspecId
        Write-Verbose "Agent Session Guid - $AgentSessionGuid"
        Write-Verbose "Dspec Id - $DspecId"
        Write-Verbose "Session Type - $SessionType"
    }

    # construct the body
        
    $commonPayload = @{}

    $commonPayload.userId = $UserId
    $commonPayload.vmId   = $VMId
    $commonPayload.dtemplateId = $PoolId
    $commonPayload.agentSessionGuid = $AgentSessionGuid
    $commonPayload.sessionType = $SessionType

    if ($PSBoundParameters.ContainsKey('DspecId')) {
        $commonPayload.dspecId = $DspecId
    }

    # Wrap into an array with ,@() so [] always comes in JSON
    $payloadJson = ,@([pscustomobject]$commonPayload) | ConvertTo-Json -Depth 10

    Write-Verbose "Payload details - $payloadJson"

    # Stop the User Session
    try {  
        $urlUserLogoff = "https://cloud-sg.horizon.omnissa.com/portal/v3/sessions/bulklogoff" + "?" + "org_id=$OrgId"
        Write-Verbose "URL for User Logoff: $urlUserLogoff"
        $dataUserLogoff = (Invoke-WebRequest -Uri $urlUserLogoff -Method Post -Headers $headers -Body $payloadJson -ErrorAction Stop)
        Write-Verbose "User Logoff details - $dataUserLogoff"
        if ($dataUserLogoff.StatusCode -eq "200") {
                Write-Host "Stop-HCSUserSession: User Logoff request for $UserId --> $VMId is accepted"
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Stop-HCSUserSession: Unable to Logoff $UserId Session, please check the error"
        Write-Host ($_ | Out-String)
        return
    }

}

function Get-HCSSessionCount {
    <#
        .SYNOPSIS
            Retrieves the Existing session count details 
        .DESCRIPTION
            Retrieves the Session count details per org or per pool or per poolGroup
        .PARAMETER OrgId
            Long OrgId of the organization. retrives the sessions count details for all the pools
        .PARAMETER poolId
            optional parameter , Provide the pool id to retrive the Connected & Disconnected count for the specific pool
        .PARAMETER poolGroupId
            optional parameter , Provide the poolGroup id to retrive the Connected & Disconnected count for the specific poolGroup
        .PARAMETER PoolName
            optional parameter , Provide the poolName to retrive the Connected & Disconnected count for the specific pool
        .EXAMPLE
            # Retrieves the Session Count details for all the pools
                Get-HCSSessionCount -OrgId f9b98412-658b-45db-a06b-000000000000

            # Retrieves the Session Count details for specific pool
                Get-HCSSessionCount -OrgId f9b98412-658b-45db-a06b-000000000000 -poolid 6718c5ee0000003100

    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$orgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$poolId,
        [string]$poolGroupId,
        [string]$PoolName
    )
    
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 'Content-Type' = "application/json";
    }
    #check token validity
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currenttime = (Get-Date).AddMinutes(5)
    if ($currenttime -lt $tokenexpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        break
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    if($OrgId){
        if ($PSBoundParameters.ContainsKey('PoolId') -and !$PSBoundParameters.ContainsKey('PoolGroupId')) {
            try {
                    
                $GraphQLBody = "{`"query`":`"query HorizonSessionOverview {`\n    horizonSessionOverview(`\n        orgId: `\`"$orgId`\`"`\n        templateId: `\`"$poolId`\`"`\n    ) {`\n        data {`\n            category`\n            count`\n            percentage`\n            level`\n            subCategories {`\n                state`\n                count`\n            }`\n        }`\n    }`\n}`\n`",`"variables`":{}}"
                
                $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody
                $sessionDetails = [PSCustomObject]@{
                    Connected    = $response.data.horizonSessionOverview.data | ? { $_.category -eq "CONNECTED" } | Select-Object -ExpandProperty count
                    Disconnected = $response.data.horizonSessionOverview.data | ? { $_.category -eq "DISCONNECTED" } | Select-Object -ExpandProperty count
                }
                return $sessionDetails
            }
            catch {
                Write-Host -ForegroundColor Red  "Get-HCSSessionCount: Error while retriving Session details"
                $string_err = $_ | Out-String
                Write-Host $string_err
                break
            }
        }
        elseif ($PSBoundParameters.ContainsKey('PoolGroupId') -and !$PSBoundParameters.ContainsKey('PoolId')) {
            try {        
                $GraphQLBody = "{`"query`":`"query HorizonSessionOverview {`\n    horizonSessionOverview(`\n        orgId: `\`"$orgId`\`"`\n        poolGroupId: `\`"$poolGroupId`\`"`\n    ) {`\n        data {`\n            category`\n            count`\n            percentage`\n            level`\n            subCategories {`\n                state`\n                count`\n            }`\n        }`\n    }`\n}`\n`",`"variables`":{}}"

                $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody
                $sessionDetails = [PSCustomObject]@{
                    Connected    = $response.data.horizonSessionOverview.data | ? { $_.category -eq "CONNECTED" } | Select-Object -ExpandProperty count
                    Disconnected = $response.data.horizonSessionOverview.data | ? { $_.category -eq "DISCONNECTED" } | Select-Object -ExpandProperty count
                }
                return $sessionDetails
            }
            catch {
                Write-Host -ForegroundColor Red  "Get-HCSSessionCount: Error while retriving Session details"
                $string_err = $_ | Out-String
                Write-Host $string_err
                break
            }
        }
        elseif (!$PSBoundParameters.ContainsKey('PoolGroupId') -and !$PSBoundParameters.ContainsKey('PoolId')) {
            try {
                $perPoolSessionDetails = @()
                $PoolDetails = Get-HCSPool -OrgId $orgId
                foreach ($PoolD in $PoolDetails) {
                    $poolId = $PoolD.id
                    $GraphQLBody = "{`"query`":`"query HorizonSessionOverview {`\n    horizonSessionOverview(`\n        orgId: `\`"$orgId`\`"`\n        templateId: `\`"$poolId`\`"`\n    ) {`\n        data {`\n            category`\n            count`\n            percentage`\n            level`\n            subCategories {`\n                state`\n                count`\n            }`\n        }`\n    }`\n}`\n`",`"variables`":{}}"
                    $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody
                    $sessionDetails = $response.data.horizonSessionOverview.data
                    $connectedCount = $response.data.horizonSessionOverview.data | ? { $_.category -eq "CONNECTED" } | Select-Object -ExpandProperty count
                    $disConnectedCount = $response.data.horizonSessionOverview.data | ? { $_.category -eq "DISCONNECTED" } | Select-Object -ExpandProperty count
                    $perPoolSessionDetail = [PSCustomObject]@{
                        PoolName     = $PoolD.name
                        PoolId       = $poolId
                        Connected    = $connectedCount
                        Disconnected = $disConnectedCount
                    }
                    $perPoolSessionDetails += $perPoolSessionDetail   
                }
                return $perPoolSessionDetails
            }
            catch {
                Write-Host -ForegroundColor Red  "Get-HCSSessionCount: Get-HCSSessionCount: Error while retriving Session details"
                $string_err = $_ | Out-String
                Write-Host $string_err
                break
            }
        }
        elseif ($PSBoundParameters.ContainsKey('PoolGroupId') -and $PSBoundParameters.ContainsKey('PoolId')) {
            Write-Host -ForegroundColor Yellow  "Get-HCSSessionCount: Please verify the parameters; only one of PoolId or PoolGroupId is allowed with OrgId"
        }
    }
    else{
        Write-Host -ForegroundColor Yellow  "Get-HCSSession: Please verify the parameters - OrgId is required or unable to fetch from token context"
    }

}

function Get-HCSSession {
    <#
        .SYNOPSIS
            Retrieves the Existing sessions details 
        .DESCRIPTION
            Retrieves the Session details per org or per pool or per poolGroup
            The output contains vmName, Userd, UserName,  poolid, poolType, loginTime, SessionState and etc
        .PARAMETER OrgId
            Long OrgId of the organization. retrives the sessions details for all the pools
        .PARAMETER poolId
            optional parameter , Provide the pool id to retrive session details for the specific pool
        .PARAMETER poolGroupId
            optional parameter , Provide the poolGroup id to retrive session details for the specific poolGroup
        .PARAMETER PoolName
            optional parameter , Provide the poolName to retrive session details for the specific pool
        .EXAMPLE
            # Retrieves the Session  details for all the pools
                Get-HCSSession -OrgId f9b98412-658b-45db-a06b-000000000000

            # Retrieves the Session  details for specific pool
                Get-HCSSession -OrgId f9b98412-658b-45db-a06b-000000000000 -poolid 6718c5ee0000003100

            # Retrieves the Basic Session  details
                Get-HCSSession -orgId f9b98412-658b-45db-a06b-000000000000 | select vmName,userId,username,sessionType,sessionStatus,@{N="SessionStateDuration-Days";E={ New-TimeSpan -Seconds $_.sessionStateDuration}}

                Get-HCSSession -orgId f9b98412-658b-45db-a06b-000000000000 -poolId 6718xxxxxxx0xx | select vmName,userId,username,sessionType,sessionStatus,@{N="SessionStateDuration-Days";E={ New-TimeSpan -Seconds $_.sessionStateDuration}}

                Get-HCSSession -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 6718cxxx7426f5xxxa | select vmName,userId,username,sessionType,sessionStatus,@{N="SessionStateDuration-Days";E={ New-TimeSpan -Seconds $_.sessionStateDuration}}

    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$poolId,
        [string]$poolGroupId,
        [string]$PoolName
    )
    
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 'Content-Type' = "application/json";
    }
    #check token validity
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currenttime = (Get-Date).AddMinutes(5)
    if ($currenttime -lt $tokenexpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        break
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    if ($OrgId){
        if ($PSBoundParameters.ContainsKey('PoolId') -and !$PSBoundParameters.ContainsKey('PoolGroupId')) {
            try {
                    
                $GraphQLBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$orgId`\`"`\n        templateId: `\`"$poolId`\`"`\n    size: 1000\n) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"
                
                $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody -ErrorAction Stop
                Write-Verbose "$response"
                $pagecount = $response.data.horizonSessions.totalPages
                Write-Verbose "Total Pages - $pagecount"
                if ($pagecount -eq "1") {
                    $sessionDetails = $response.data.horizonSessions.content
                    return $sessionDetails
                }
                else {
                    try {
                        $pagenumbers = -1
                        $dataarray = @()
                        Do {
                            [int]$pagenumbers += 1      
                            $GraphQLMorePagesBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$orgId`\`"`\n        templateId: `\`"$poolId`\`"`\n    size: 1000\n    page: `\`"$pagenumbers`\`"`\n) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"
                            Write-Verbose "$GraphQLMorePagesBody"     
                            $resultsbypage = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLMorePagesBody -ErrorAction Stop
                            Write-Verbose $resultsbypage
                            $dataarray += $resultsbypage.data.horizonSessions.content
                            $pagecount -= 1
                        } while ($pagecount -gt 0)
                        return $dataarray
                    }
                    catch {
                        Write-Host -ForegroundColor Red  "Get-HCSSession: Error while retriving Session details using $PoolId"
                        $string_err = $_ | Out-String
                        Write-Host $string_err
                        break
                    }
                }
            }
            catch {
                Write-Host -ForegroundColor Red  "Get-HCSSession: Error while retriving Session details using Pool Id"
                $string_err = $_ | Out-String
                Write-Host $string_err
                break
            }
        }
        elseif ($PSBoundParameters.ContainsKey('PoolGroupId') -and !$PSBoundParameters.ContainsKey('PoolId')) {
            try {
            
                $GraphQLBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$orgId`\`"`\n        poolGroupId: `\`"$poolGroupId`\`"`\n    size: 1000\n) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"

                $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody -ErrorAction Stop
                $pagecount = $response.data.horizonSessions.totalPages
                Write-Verbose "Pagecount - $pagecount"
                if ($pagecount -eq "1") {
                    $sessionDetails = $response.data.horizonSessions.content
                    return $sessionDetails
                }
                else {
                    try {
                        $pagenumbers = -1
                        $dataarray = @()
                        Do {
                            [int]$pagenumbers += 1
                            $GraphQLMorePagesBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$orgId`\`"`\n        poolGroupId: `\`"$poolGroupId`\`"`\n    size: 1000\n    page: `\`"$pagenumbers`\`"`\n) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"
                            Write-Verbose "$GraphQLMorePagesBody"     
                            $resultsbypage = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLMorePagesBody -ErrorAction Stop
                            Write-Verbose $resultsbypage
                            $dataarray += $resultsbypage.data.horizonSessions.content
                            $pagecount -= 1
                        } while ($pagecount -gt 0)
                        return $dataarray
                    }
                    catch {
                        Write-Host -ForegroundColor Red  "Get-HCSSession: Error while retriving Session details using PoolGroup Id"
                        $string_err = $_ | Out-String
                        Write-Host $string_err
                        break
                    }
                }
            }
            catch {
                Write-Host -ForegroundColor Red  "Get-HCSSession: Error while retriving Session details using PoolGroup Id"
                $string_err = $_ | Out-String
                Write-Host $string_err
                break
            }
        }
        elseif (!$PSBoundParameters.ContainsKey('PoolGroupId') -and !$PSBoundParameters.ContainsKey('PoolId')) {
                        $poolDetails = Get-HCSPool -OrgId $OrgId
            Write-Verbose "Pool Details - $($poolDetails | Out-String)"
            Write-Verbose "Total Pools in the Org - $($poolDetails.Count)"
            $allSessionDetails = @()

            foreach ($pool in $poolDetails) {
                try {
                    $templateId = $pool.id
                    Write-Verbose "Fetching sessions for pool: $($pool.name) id: $templateId"

                    $GraphQLBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$orgId`\`"`\n        templateId: `\`"$templateId`\`"`\n    size: 1000\n) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"

                    $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody -ErrorAction Stop
                    Write-Verbose "$response"
                    $pagecount = [int]$response.data.horizonSessions.totalPages
                    Write-Verbose "Total Pages - $pagecount"

                    $poolSessions = @()
                    if ($pagecount -le 1) {
                        $poolSessions = $response.data.horizonSessions.content
                    }
                    else {
                        for ($page = 0; $page -lt $pagecount; $page++) {
                            $GraphQLMorePagesBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$orgId`\`"`\n        templateId: `\`"$templateId`\`"`\n    size: 1000\n    page: `\`"$page`\`"`\n) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"
                            Write-Verbose "Fetching page $page for pool $templateId"
                            $resultsbypage = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLMorePagesBody -ErrorAction Stop
                            Write-Verbose $resultsbypage
                            $poolSessions += $resultsbypage.data.horizonSessions.content
                        }
                    }

                    $allSessionDetails += $poolSessions
                }
                catch {
                    Write-Host -ForegroundColor Red  "Get-HCSSession: Error while retrieving session details for pool $($pool.id)"
                    Write-Host ($_ | Out-String)
                    continue
                }
            }
            return $allSessionDetails
        }
        elseif ($PSBoundParameters.ContainsKey('PoolGroupId') -and $PSBoundParameters.ContainsKey('PoolId')) {
            Write-Host -ForegroundColor Yellow  "Get-HCSSession: Please verify the parameters; only one of PoolId or PoolGroupId is allowed"
        }
        else{
            Write-Host -ForegroundColor Yellow  "Get-HCSSession: Please verify the parameters"
        }
    }
    else{
        Write-Host -ForegroundColor Yellow  "Get-HCSSession: Please verify the parameters - OrgId is required or unable to fetch from token context"
    }

}

function Get-HCSSessionCountTotal {

    [CmdletBinding()]
    Param(

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 'Content-Type' = "application/json";
    }
    #check token validity
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currenttime = (Get-Date).AddMinutes(5)
    if ($currenttime -lt $tokenexpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        break
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Session Count across all the pools
    try {
        $GraphQLBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$OrgId`\`"`\n        size: 1000`\n    ) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"
        Write-Verbose "GraphQLBody- $GraphQLBody"
        $response = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLBody
        $pagecount = $response.data.horizonSessions.totalPages
        write-verbose "Pagecount - $pagecount"
        Write-Verbose $pagecount
        if ($pagecount -eq "1") {
            $sessionDetails = $response.data.horizonSessions.content
            return $sessionDetails.count
        }
        else {
            try {
                $pagenumbers = -1
                $dataarray = @()
                Do {
                    [int]$pagenumbers += 1     
                    $GraphQLMorePagesBody = "{`"query`":`"query HorizonSessions {`\n    horizonSessions(`\n        orgId: `\`"$OrgId`\`"`\n        size: 1000`\n    ) {`\n        orgId`\n        templateId`\n        poolGroupId`\n        sessionStatus`\n        size`\n        totalElements`\n        totalPages`\n        content {`\n            vmId`\n            vmName`\n            userId`\n            dspecId`\n            agentSessionGuid`\n            agentSessionId`\n            sessionType`\n            templateType`\n            templateId`\n            clientId`\n            sessionStatus`\n            lastAssignedTime`\n            lastLoginTime`\n            username`\n            releaseSessionOnDeassign`\n            entitlementId`\n            orgId`\n            sessionStateDuration`\n            viewClientProtocol`\n        }`\n    }`\n}`",`"variables`":{}}"
                    Write-Verbose "$GraphQLMorePagesBody"    
                    $resultsbypage = Invoke-RestMethod 'https://cloud-sg.horizon.omnissa.com/graphql/' -Method 'POST' -Headers $headers -Body $GraphQLMorePagesBody -ErrorAction Stop
                    Write-Verbose $resultsbypage
                    $dataarray += $resultsbypage.data.horizonSessions.content
                    $pagecount -= 1
                } while ($pagecount -gt 0)
                return $dataarray.count
            }
            catch {
                Write-Host -ForegroundColor Red  "Get-HCSSessionCountTotal: Error while retriving Session details"
                $string_err = $_ | Out-String
                Write-Host $string_err
                break
            }
        } 
        $sessionDetails = $response.data.horizonSessionOverview.data
        Write-Verbose $sessionDetails
        $totalSessionCount = ($sessionDetails | Measure-Object -Property Count -Sum).Sum
        return $totalSessionCount
    } 
    catch {
        Write-Host -ForegroundColor Red  "Get-HCSSessionCountTotal: Error while retriving Session details"
        $string_err = $_ | Out-String
        Write-Host $string_err
        break
    }
    Write-Verbose "Session Count - $totalSessionCount"
}

function Get-HCSPublishedAppsEntitlements {
    <#
    .SYNOPSIS
        Retrieves the per PoolGroup entitlements for published applications.

    .DESCRIPTION
        The Get-HCSPublishedAppsEntitlements function retrieves entitlement details for published applications within a specified organization and pool group. 
        It requires an OrgId and optionally accepts a PoolGroupId and AppGroupId to filter the results.
        If poolGroupId isn't provided, it retrieves entitlements for all published applications in the organization. 
        The function checks for a valid access token, retrieves published app details, and then fetches entitlement information for each application, returning a custom object with relevant details.

    .PARAMETER orgId
        The unique identifier (GUID) of the organization. This parameter is mandatory.

    .PARAMETER poolGroupId
        The identifier of the pool group to filter the published applications. This parameter is optional.

    .PARAMETER appGroupId
        The identifier of the application group to filter the published applications. This parameter is optional.

    .EXAMPLE
        Get-HCSPublishedAppsEntitlements -orgId f9b98412-658b-45db-a06b-000000000000
        retrieves all published applications entitlements for the specified organization. 

    .EXAMPLE
        Get-HCSPublishedAppsEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd
        retrieves all published applications entitlements for the specified organization and pool group.

    .EXAMPLE
        Get-HCSPublishedAppsEntitlements -orgId f9b98412-658b-45db-a06b-000000000000 -poolGroupId 672bxxxxxx4exxd -appGroupId "appGroupIdValue"
        retrieves all published applications entitlements for the specified organization, pool group, and application group.

    .NOTES
        Requires a valid HCS access token to be set in the environment variable $env:HCSAccessToken.
        Make sure to renew the token if expired using Get-HCSAccessToken before running this function.
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$orgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$poolGroupId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$appGroupId
    )

    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    Write-Verbose $tokenexpiry
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Get all the published apps details 
    $dataPublishedApp = Get-HCSPublishedApps -OrgId $orgId
    if ($null -eq $dataPublishedApp) {
        Write-Host -ForegroundColor Red "Get-HCSPublishedAppsEntitlements: Unable to retrieve Published App details"
        return  
    }
    else {
        Write-Verbose "Get-HCSPublishedAppsEntitlements: Retrieved Published App details successfully"
        write-Verbose "$dataPublishedApp"
        foreach ($app in $dataPublishedApp) {
            $appGroupId = $app.applications.appGroupId
            Write-Verbose "Processing App: $($app.applications.Name) with AppGroupId: $appGroupId and part of PoolGroupId: $($app.poolId)"
            
            # Call Get-HCSEntitlements for each app
            $entitlements = Get-HCSEntitlements -orgId $orgId -poolGroupId $app.poolId -appGroupId $appGroupId 
            
            if ($null -ne $entitlements) {
                Write-Verbose "Entitlements for App: $($app.applications.Name) retrieved successfully"
                foreach ($entitlement in $entitlements) {
                    [PSCustomObject]@{
                        AppName           = $app.applications.Name
                        AppDisplayName    = $app.applications.displayName
                        ApplicationType   = $app.applications.applicationType
                        PoolGroupName     = $app.poolName
                        EntitlementId     = $entitlement.entitlementId
                        EntitlementType   = $entitlement.entitlementType
                        DomainName        = $entitlement.domainName
                        Name              = $entitlement.name
                        TotalDesktopsAssigned     = $entitlement.totalDesktops
                        TotalApplicationsAssigned = $entitlement.totalApplications
                    }
                }
            }
            else {
                Write-Verbose "No entitlements found for App: $($app.appName)"
                [PSCustomObject]@{
                    AppName           = $app.applications.Name
                    AppDisplayName    = $app.applications.displayName
                    ApplicationType   = $app.applications.applicationType
                    PoolGroupName     = $app.poolName
                    EntitlementId     = "NA"
                    EntitlementType   = "NA"
                    DomainName        = "NA"
                    Name              = "NA"
                    TotalDesktopsAssigned      = "NA"
                    TotalApplicationsAssigned = "NA"
                }

            }
        }
    }
}

# -- MISC --

function Get-RetrieveByPage {
    <#
    .SYNOPSIS
        if the response has more than 1 page, this cmdlet helps in retriving the information
    .DESCRIPTION
        if the response has more than 1 page, this cmdlet helps in retriving the information,
        Written to use inside one or more cmdlets and not available to use/export
    .PARAMETER url
        Provided the request url
    .PARAMETER Method
        Which method to be called , GET / POST - defaulted to GET always
    .PARAMETER Body
        Provide the body for the request
    .EXAMPLE
        Get-RetrieveByPage -url https://connect.omnissa.com/xxxxx -Method GET -Body {}
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$url,

        [Parameter(Mandatory = $false)]
        [string]$Method = "GET",

        [Parameter(Mandatory = $false)]
        [switch]$Body
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
        'Content-Type'  = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    Write-Verbose "Token is valid"

    try {
        # Fetch initial data to get page count
        $data = Invoke-RestMethod -Uri $url -Method $Method -Headers $headers -ErrorAction Stop
        $pageCount = $data.totalPages
        Write-Verbose "PageCount - $pageCount"

        # If no paging, return data directly
        if ($pageCount -eq 0) {
            return $data
        }

        # Initialize variables
        $dataArray = @()
        $pageNumber = 0
        $urlWithPageParam = $url + "&page="

        # Process pages
        do {
            $pagedUrl = "$urlWithPageParam$pageNumber"
            Write-Verbose "Fetching page: $pagedUrl"

            $pagedData = if ($Body.IsPresent) {
                Invoke-RestMethod -Uri $pagedUrl -Method $Method -Body $Body -Headers $headers -ErrorAction Stop
            }
            else {
                Invoke-RestMethod -Uri $pagedUrl -Method $Method -Headers $headers -ErrorAction Stop
            }

            $dataArray += $pagedData.content
            $pageNumber++

        } while ($pageNumber -lt $pageCount)

        return $dataArray

    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-RetrieveByPage: Error while retrieving page count number"
        Write-Host $_.Exception.Message
        return
    }
}

# --- Image related ---

function Get-HCSImages {
    <#
    .SYNOPSIS
        Retrieves Image details in a specific org
    .DESCRIPTION
        The Get-HCSImages cmdlet is utilized to retrieve information about the Images created in next-gen . 
        When the Get-HCSImages cmdlet is used with OrgID, it will provide details of all the images created in that Org.
        Furthermore, when the cmdlet is used with OrgID and ImageID, it retrieves the configured properties of a specific image. 
        Similarly, when used with OrgID and ImageName, it retrieves the  properties of a specific image.
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER ImageId
        Please provide the ImageId for a specific pool
    .PARAMETER ImageName
        Please provide the ImageName for a specific pool
    .EXAMPLE
        Get-HCSImages
    .EXAMPLE
        Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000
    .EXAMPLE
        Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 667500dd39d000023f7d5fd    
    .EXAMPLE
        Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000 | select id,name,os,multiSession
        
        Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageName "NextGenImage1"
        .EXAMPLE
            # Pipeline example: fetch markers for a specific image by id
            Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageMarkers
        .EXAMPLE
            # Pipeline example: get ids and then fetch markers
            Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000 | Select-Object -ExpandProperty id | Get-HCSImageMarkers
    #>
    [CmdletBinding(DefaultParameterSetName = 'OrgId')]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ParameterSetName = 'OrgId')]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$ImageId,
        [String]$ImageName
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Construct base URL
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1/images?org_id=$OrgId&page=0&size=1000&sort=asc"
    write-Verbose "Base URL: $baseUrl"

    # Fetch images based on parameters
    try {
        if ($ImageId) {
            # Fetch by ImageId
            $imageUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1/images/$ImageId" + "?" + "org_id=$OrgId"
            Write-Verbose "Fetching image details for ImageId: $ImageId"
            Write-Verbose "Image URL: $imageUrl"
            return (Invoke-RestMethod -Uri $imageUrl -Method Get -Headers $headers -ErrorAction Stop)
        }
        elseif ($ImageName) {
            # Fetch all images and search by ImageName
            $imageData = (Invoke-RestMethod -Uri "$baseUrl" -Method Get -Headers $headers -ErrorAction Stop).content
            Write-Verbose "All Images Information - $imageData"
            $image = $imageData | Where-Object { $_.name -eq $ImageName }
            if ($image) {
                $imageUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1/images/$($image.id)" + "?" + "org_id=$OrgId"
                Write-Verbose "Fetching image details for ImageName: $ImageName"
                Write-Verbose "Image URL: $imageUrl"
                return (Invoke-RestMethod -Uri $imageUrl -Method Get -Headers $headers -ErrorAction Stop)
            }
            else {
                Write-Host -ForegroundColor Red "Get-HCSImages: Image with name $ImageName not found"
                Write-Host $_.Exception.Message
            }
        }
        else {
            # Return all images if no specific ImageId or ImageName provided
            Write-Verbose "No ImageId or ImageName provided, returning all images for OrgId: $OrgId"
            return (Invoke-RestMethod -Uri "$baseUrl" -Method Get -Headers $headers -ErrorAction Stop).content
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSImages: Error retrieving image details, Please check provided parameters"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSImageId {
    <#
    .SYNOPSIS
        Retrieves ImageID of a specific image
    .DESCRIPTION
        The Get-HCSImageId cmdlet is used to retrieve the ImageId of a particular image 
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER ImageName
        Please specify the ImageName for which you need to retrieve the ImageId.
    .EXAMPLE
        Get-HCSImageId -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageName W10-Image-01
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$ImageName
    )  
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 'Accept' = "*/*";
    }
    #check token validity
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currenttime = (Get-Date).AddMinutes(5)
    if ($currenttime -lt $tokenexpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        break
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    #Find the ImageId
    try {
        $imageUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1/images?size=1000&org_id=$OrgId"
        $images_info_complete = (Invoke-RestMethod -Uri $imageUrl -Method Get -Headers $headers -ErrorAction Stop).content

        # Use Where-Object to find the image by name
        $image = $images_info_complete | Where-Object { $_.name -eq $ImageName }

        if ($image) {
            return $image.id
        }
        else {
            Write-Host -ForegroundColor Red "Get-HCSImageId: Image with name $ImageName not found"
            return
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSImageId: Unable to retrieve ImageId with given ImageName"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSImageVersion {
    <#
    .SYNOPSIS
        Retrieves ImageVersion details ofa  particular image
    .DESCRIPTION
        The Get-HCSImageVersion cmdlet is used to retrieve the ImageVersion of a particular image 
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER ImageId
        Please specify the ImageId for which you need to retrieve the ImageVersions.
    .PARAMETER VersionId
        Please specify the VersionId for which you need to retrieve the ImageVersions.
    .EXAMPLE
        Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65
    .EXAMPLE
        Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65

        Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -VersionId 67h67y089f3c5

        Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 675xxxxa7929 | Select @{N="Version Name";E={$_.name}},@{N="Versionid";E={$_.id}},@{N="ImageId";E={$_.streamId}},State,Status | ft

        Get-HCSImageVersion -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 67583aa939727a6247ea7929 | Select @{N="Version Name";E={$_.name}},@{N="VersionId";E={$_.id}},State,@{N="MarkerId";E={$_.markers.id}},@{N="MarkerName";E={$_.markers.name}} | ft
    .EXAMPLE
        # Pipeline example: request versions for an image streamed from Get-HCSImages
        Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageVersion

    #>

    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true, Position = 0)]
        [Alias('Id')]
        [String]$ImageId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$VersionId,

        [Parameter(ValueFromPipeline = $true)]
        [psobject]$InputObject
    )  

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Accept'        = "*/*";
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Allow ImageId from pipeline input (string or object with 'id'/'imageId')
    if (-not $ImageId -and $InputObject) {
        if ($InputObject -is [string]) { $ImageId = $InputObject }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'id') { $ImageId = $InputObject.id }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'imageId') { $ImageId = $InputObject.imageId }
    }

    if (-not $ImageId) {
        Write-Host -ForegroundColor Red "ImageId is required. Provide -ImageId or pipe an object with an 'id' property."
        return
    }

    # Base URL
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1/images/$ImageId/versions"

    # Build the URL based on parameters
    $url = if ($VersionId) {
        "$baseUrl/$VersionId" + "?" + "org_id=$OrgId"
    }
    else {
        "$baseUrl" + "?" + "org_id=$OrgId&size=1000"
    }

    # Execute the request
    try {
        $response = (Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop)

        if ($VersionId) {
            return $response
        }
        else {
            return $response.content
        }
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSImageVersion: Unable to retrieve Image Version details"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSImageCopies {
    <#
    .SYNOPSIS
        Retrieves ImageCopies details of specific or all the images in a specific org
    .DESCRIPTION
        The Get-HCSImageCopies cmdlet is used to retrieve the ImageCopies details of specific or all the images in a specific org
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER ImageId
        Please specify the ImageId for which you need to retrieve the ImageCopies.
    .PARAMETER VersionId
        Please specify the VersionId for which you need to retrieve the ImageCopies.
    .PARAMETER CopyId
        Please specify the CopyId for which you need to retrieve the ImageCopies.
    .PARAMETER ProviderId
        Please specify the ProviderId for which you need to retrieve the ImageCopies.
    .PARAMETER LimitedOutput
         parameter accepts a boolean value of $true or $false as input. When set to $true, limited output will be provided 
    .EXAMPLE
        Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000 
    .EXAMPLE
        Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 
    .EXAMPLE
        Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -VersionId 67h67y089f3c5
    .EXAMPLE
        Get-HCSImageCopies -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -VersionId 67h67y089f3c5 -LimitedOutput $true
    .EXAMPLE
        # Pipeline example: fetch image copies by piping an image id
        Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageCopies
    #>

    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('Id')]
        [String]$ImageId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [String]$VersionId,

        [ValidateNotNullOrEmpty()]  
        [Parameter(Mandatory = $false)]
        [String]$CopyId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [Alias('ProviderId')]
        [String]$ProviderInstanceId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$Generation_type,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]        
        [bool]$Include_Catalog_Details,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [bool]$LimitedOutput,

        [Parameter(ValueFromPipeline = $true)]
        [psobject]$InputObject
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Accept'        = "application/json";
        'Content-Type' = 'application/json';
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    # Base URL for API
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1"

    # Allow ImageId from pipeline input (string or object with 'id'/'imageId')
    if (-not $ImageId -and $InputObject) {
        if ($InputObject -is [string]) { $ImageId = $InputObject }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'id') { $ImageId = $InputObject.id }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'imageId') { $ImageId = $InputObject.imageId }
    }

    # Build the URL based on parameters
    $url = if ($ImageId -and $VersionId) {
        if ($CopyId) {
            "$baseUrl/images/$ImageId/versions/$VersionId/copies/$CopyId" + "?" + "org_id=$OrgId"
        }
        elseif ($ProviderInstanceId) {
            $providerUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1/image-copies?org_id=$OrgId&size=1000&page=0&sort=name,asc&search=providerInstanceId%20`$eq%20$ProviderInstanceId"
            if ($PSBoundParameters.ContainsKey('Include_Catalog_Details') -and $Include_Catalog_Details) {
                $providerUrl += "&include_catalog_details=true"
            }
            if ($PSBoundParameters.ContainsKey('Generation_type') -and $Generation_type) {
                $providerUrl += "&generation_type=$Generation_type"
            }
            $providerUrl
        }
        elseif ($LimitedOutput) {
            "$baseUrl/images/$ImageId/versions/$VersionId/copies?org_id=$OrgId&page=0&size=1&sort=asc"
        }
        else {
            "$baseUrl/images/$ImageId/versions/$VersionId/copies?org_id=$OrgId&page=0&size=1000&sort=asc"
        }
    }
    else {
        $defaultUrl = "$baseUrl/image-copies?org_id=$OrgId&size=1000&sort=asc"
        if ($PSBoundParameters.ContainsKey('Include_Catalog_Details') -and $Include_Catalog_Details) {
            $defaultUrl += "&include_catalog_details=true"
        }
        if ($PSBoundParameters.ContainsKey('Generation_type') -and $Generation_type) {
            $defaultUrl += "&generation_type=$Generation_type"
        }
        $defaultUrl
    }
    Write-Verbose "URL: $url"
    # Execute the request
    try {
        $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop 

        if ($response -is [string]) {
            Write-Verbose "Response is a string, converting from JSON"
            $obj = $response | ConvertFrom-Json -AsHashtable -ErrorAction Stop
        } else {
            $obj = $response
        }

        # Normalize to an array even if content is a single item or $null
        $content = @($obj['content'])

        if (-not $content -or $content.Count -eq 0) {
            Write-Verbose "No items in 'content'"
            return
        }

        # Convert each hashtable to PSCustomObject
        $items = $content | ForEach-Object { [pscustomobject]$_ }

        # Return the collection (pipeline-friendly)
        return $items
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSImageCopies: Unable to retrieve Image Copy details"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSImageMarkers {
    <#
    .SYNOPSIS
        Retrieves ImageMaker details of a specific Image
    .DESCRIPTION
        The Get-HCSImageMarkers cmdlet is used to retrieve the ImageMaker details of a specific image
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER ImageId
        Please specify the ImageId for which you need to retrieve the Image Maker Information.
    .PARAMETER MarkerId
        Please specify the MarkerId for which you need to retrieve check the image details.
    .EXAMPLE
        Get-HCSImageMarkers -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 
    .EXAMPLE
        Get-HCSImageMarkers -OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 6c879d8988ds65 -MarkerId 67h67y089f3c5
    .EXAMPLE
        # Pipeline example: fetch markers for an image id streamed from Get-HCSImages
        Get-HCSImages -ImageId 66eace1a12e83d2e6ea2f928 | Get-HCSImageMarkers
    .EXAMPLE
        # Pipeline example: extract ids and fetch markers
        Get-HCSImages -OrgId f9b98412-658b-45db-a06b-000000000 | Select-Object -ExpandProperty id | Get-HCSImageMarkers
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true, Position = 0)]
        [Alias('Id')]
        [String]$ImageId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$MarkerId,

        [Parameter(ValueFromPipeline = $true, Position = 0)]
        [psobject]$InputObject
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken";
        'Accept'        = "application/json";
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Allow ImageId from pipeline input (either a string or an object with 'id'/'imageId' property)
    if (-not $ImageId -and $InputObject) {
        if ($InputObject -is [string]) { $ImageId = $InputObject }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'id') { $ImageId = $InputObject.id }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'imageId') { $ImageId = $InputObject.imageId }
    }

    if ($ImageId) { Write-Verbose "Using ImageId: $ImageId" }
    else {
        Write-Host -ForegroundColor Red "ImageId is required to retrieve marker details. Provide -ImageId or pipe an object with an 'id' property."
        return
    }

    # Base URL for API
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/ims-catalog/v1/images/$ImageId/markers"
    Write-Verbose "Markers API Base URL: $baseUrl"

    # Build the URL based on parameters
    $url = if ($MarkerId) {
        "$baseUrl/$MarkerId" + "?" + "org_id=$OrgId"
    }
    else {
        "$baseUrl" + "?" + "org_id=$OrgId&include_template_info=true&page=0&size=1000&sort=asc"
    }

    Write-Verbose "Markers API Final URL: $url"

    # Execute the request
    try {
        $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        write-Verbose "Markers API Response: $response"
        if ($response.PSObject.Properties.Name -contains "content") {
            return $response.content
        }
        else {
            return $response
        }    
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Get-HCSImageMarkers: Unable to retrieve Marker details"
        Write-Host $_.Exception.Message
    }
}

function Copy-HCSImage { 
    <#
    .SYNOPSIS
        Create a New Image copy
    .DESCRIPTION
        The Copy-HCSImage cmdlet is used to create a new image copy from an Image or version of the image
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER ImageName
        Please specify the ImageName form where you would like to initiate the copy - it's an optional parameter if the clone parameter is mentioned as version
    .PARAMETER ImageId
        Please provide the ImageId of the image needs to copied / cloned
    .PARAMETER VersionId
        Please provide the VersionId of the image version needs to copied / cloned
    .PARAMETER Clone
        Please specify the clone action - allowed values are Image or Version
        choose this option based on ImageId parameter
    .PARAMETER VnetId
        Provide the vNet complete path
    .PARAMETER SubnetId
        Provide the Subnet complete path
    .PARAMETER PublicIp
        By default PublicIp is set to false and it's an optional parameter, by adding this parameter as true the new image vm gets the publicIp assigned
    .PARAMETER Description
        Please specify the description of the image copy - it's an optional parameter
    .PARAMETER VersionType
        Please specify the VersionType - allowed values are Major or Major
        By default the versionType set as True if not specified
    .EXAMPLE
        # Clone from a version

        Copy-HCSImage-OrgId f9b98412-658b-45db-a06b-000000000000 -ImageId 660ab3000000ed06c06c -VersionId 660ab000005ed06cf0d -Clone Version -Vnet "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01" -Subnet "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01/subnets/VM_01"

        #Clone from an Image

        Copy-HCSImage-OrgId f9b98412-658b-45db-a06b-000000000000 -ImageName W10-Image-01 -ImageId 660ab3000000ed06c06c -VersionId 660ab000005ed06cf0d -Clone Version -Vnet "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01" -Subnet "/subscriptions/n72df38e-20n2-5b23-67fc-84616e84dbf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01/subnets/VM_01"

    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [Alias('streamId')]
        [String]$ImageId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [Alias('id')]
        [String]$VersionId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [Alias('VNet')]
        [String]$VnetId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [Alias('Subnet')]
        [String]$SubnetId,

        [Parameter(Mandatory = $false)]
        [ValidateSet("Image", "ImageVersion")]
        [String]$CopyType = "ImageVersion",

        [Parameter(Mandatory = $false)]
        [String]$ImageName,
        [String]$PublicIp = "false",
        [String]$Description = "",

        [ValidateSet("Major", "Minor")]
        [String]$VersionType = "Major"
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Accept'        = "application/json"; 
        'Content-Type'  = "application/json";
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    Write-Verbose "Token is valid"
    write-Verbose "OrgId: $OrgId, ImageId: $ImageId, VersionId: $VersionId, CopyType: $CopyType, VnetId: $VnetId, SubnetId: $SubnetId, PublicIp: $PublicIp, Description: $Description, VersionType: $VersionType"

    # Validate ImageId and VersionId
    if (-not $ImageId -and $VersionId) {
        Write-Host -ForegroundColor Red "Copy-HCSImage: ImageId and VersionId are required. Provide -ImageId & -VersionId or pipe from Get-HCSImageVersion."
        return
    }
    if ($CopyType -eq "ImageVersion" -and -not $VersionId) {
        Write-Host -ForegroundColor Red "Copy-HCSImage: VersionId is required when CopyType is 'ImageVersion'. Provide -VersionId or pipe from Get-HCSImageVersion."
        return
    }

    # Validate ImageName is provided when CopyType is Image
    if ($CopyType -eq "Image") {
        if (-not ($PSBoundParameters.ContainsKey('ImageName'))) {
            Write-Host -ForegroundColor Red "Copy-HCSImage: ImageName is Mandatory parameter when CopyType is set to 'Image'. Provide -ImageName."
            return
        }
    }

    # Set clone action
    switch ($CopyType.ToLower()) {
        "image" { $action = "clone-image" }
        "imageversion" { $action = "clone-version" }
        default {
            Write-Host -ForegroundColor Red -BackgroundColor Black "Copy-HCSImage: Invalid copy type. Use 'Image' or 'ImageVersion'."
            return
        }
    }

    # Public IP handling
    $PublicIp = if ($PublicIp.ToLower() -eq "true") { "true" } else { "false" }

    # Validate VnetId and SubnetId format (basic check for Azure resource ID format)
    if ($VnetId -notmatch "^/subscriptions/.+/resourceGroups/.+/providers/Microsoft\.Network/virtualNetworks/.+$") {
        Write-Host -ForegroundColor Red "Copy-HCSImage: Invalid VnetId format. Provide the complete Azure resource ID for the virtual network."
        return
    }
    if ($SubnetId -notmatch "^/subscriptions/.+/resourceGroups/.+/providers/Microsoft\.Network/virtualNetworks/.+/subnets/.+$") {
        Write-Host -ForegroundColor Red "Copy-HCSImage: Invalid SubnetId format. Provide the complete Azure resource ID for the subnet."
        return
    }

    # If VNet/Subnet not provided, attempt to auto-select preferred network from the provider for this image/version
    try {
        if (-not $VNetId -or -not $SubnetId) {
            if ($ImageId -and $VersionId) {
                $imageCopyInfo = Get-HCSImageCopies -OrgId $OrgId -ImageId $ImageId -VersionId $VersionId -LimitedOutput $true
            }
            elseif ($ImageId) {
                $imageCopyInfo = Get-HCSImageCopies -OrgId $OrgId -ImageId $ImageId -LimitedOutput $true
            }
            if ($imageCopyInfo -and $imageCopyInfo.providerInstanceId) {
                $provId = $imageCopyInfo.providerInstanceId
                Write-Verbose "Auto-selecting preferred VNet/Subnet for provider $provId"
                $netResp = Get-HCSNetworks -OrgId $OrgId -ProviderInstanceId $provId -Preffered $true
                if ($netResp) {
                    $netList = @()
                    if ($netResp.PSObject.Properties.Name -contains 'desktop') { $netList = $netResp.desktop }
                    elseif ($netResp.PSObject.Properties.Name -contains 'content') { $netList = $netResp.content }
                    elseif ($netResp -is [System.Array]) { $netList = $netResp }
                    else { $netList = @($netResp) }

                    $firstSubnet = $netList | Where-Object { ($_.kind -and ($_.kind -match 'subnet' -or $_.kind -match 'subnets')) -or ($_.data -and $_.data.name) } | Select-Object -First 1
                    if ($firstSubnet) {
                        if (-not $SubnetId) {
                            if ($firstSubnet.id) { $SubnetId = $firstSubnet.id }
                            elseif ($firstSubnet.data -and $firstSubnet.data.parent -and $firstSubnet.data.name) { $SubnetId = "$($firstSubnet.data.parent)/subnets/$($firstSubnet.data.name)" }
                        }
                        if (-not $VNetId) {
                            if ($firstSubnet.data -and $firstSubnet.data.parent) { $VNetId = $firstSubnet.data.parent }
                            elseif ($SubnetId) { $VNetId = ($SubnetId -replace '/subnets/.*$','') }
                        }
                        Write-Verbose "Auto-selected VNetId='$VNetId', SubnetId='$SubnetId'"
                    }
                    else {
                        Write-Verbose "No preferred subnets found for provider $provId"
                    }
                }
            }
        }
    }

    catch {
        Write-Verbose "Copy-HCSImage: Unable to auto-select preferred network values. $_"
    }

    # Validate VnetId & SubnetId against preferred networks of Horizon Cloud

    # 1 - Fetch the providerInstanceId from image copy info
    $imageCopyInfo = Get-HCSImageCopies -OrgId $OrgId -ImageId $ImageId -VersionId $VersionId -LimitedOutput $true
    if ($imageCopyInfo -and $imageCopyInfo.providerInstanceId) {
        $provId = $imageCopyInfo.providerInstanceId
        Write-Verbose "ProviderInstanceId for the image copy: $provId"

        # 2 - Fetch preferred networks for this provider
        $netResp = Get-HCSNetworks -OrgId $OrgId -ProviderInstanceId $provId -Preffered $true
        if ($netResp -and $netResp.desktop) {
            $desktopNetworks = @($netResp.desktop)
            Write-Verbose "Preferred desktop networks retrieved for provider $provId - $($desktopNetworks | Measure-Object | Select-Object -ExpandProperty Count) networks found"
            Write-Verbose "Preferred desktop networks details: $($desktopNetworks | ConvertTo-Json -Depth 4)"
            # 3 - Validate VnetId against .desktop.data.parent
            $matchedVnet = $desktopNetworks | Where-Object { $_.data -and $_.data.parent -ieq $VnetId }
            write-Verbose "Matching VnetId '$VnetId' against preferred networks for provider '$provId'"
            if (-not $matchedVnet) {
                $availableVnets = ($desktopNetworks | Where-Object { $_.data -and $_.data.parent } | Select-Object -ExpandProperty data | Select-Object -ExpandProperty parent -Unique) -join "`n  "
                Write-Host -ForegroundColor Red "Copy-HCSImage: VnetId '$VnetId' is not a preferred network for provider '$provId'."
                Write-Host -ForegroundColor Yellow "Available preferred VNets:`n  $availableVnets"
                return
            }

            if ($SubnetId) {
                if (-not $provId -and $imageCopyInfo -and $imageCopyInfo.providerInstanceId) { $provId = $imageCopyInfo.providerInstanceId }
                if ($provId) {
                    Write-Verbose "Validating SubnetId '$SubnetId' under VNetId '$VNetId' for provider $provId"
                    $subnets = Get-HCSSubnets -OrgId $OrgId -ProviderInstanceId $provId -VnetId $VNetId
                    if (-not $subnets) { throw "Copy-HCSImage: No subnets found for VNetId '$VNetId' (Provider $provId)" }
                    $foundSubnet = $subnets | Where-Object {
                        ($_.id -and (
                            ($_.id -ieq $SubnetId) -or
                            ($_.id -like "*$SubnetId") -or
                            ($_.id -like "$VNetId*" -and $_.id -like "*$($SubnetId.Split('/')[-1])")
                        )) -or
                        ($_.subnetId -and ($_.subnetId -ieq $SubnetId)) -or
                        ($_.resourceId -and ($_.resourceId -ieq $SubnetId)) -or
                        ($_.name -and ($_.name -ieq $SubnetId))
                    } | Select-Object -First 1
                    if (-not $foundSubnet) { throw "Copy-HCSImage: SubnetId '$SubnetId' not found under VNetId '$VNetId' for provider $provId" }
                }

                Write-Verbose "VnetId and SubnetId validated successfully against preferred networks"
            }
        }
        else {
            Write-Verbose "Copy-HCSImage: No preferred desktop networks returned for provider $provId, skipping network validation"
        }
    }
    else {
        Write-Verbose "Copy-HCSImage: Unable to retrieve providerInstanceId, continuing without VNet and SubnetId validation - ensure that the provided VnetId and SubnetId are correct and belong to the same Azure environment"
    }


    $payload = @{
        orgId        = $OrgId
        assetDetails = @{
            data    = @{
                subNet = $SubnetId
                vNet   = $VNetId
            }
            options = @{
                createPublicIp = $PublicIp
            }
            type    = "AZURE_NETWORK_RESOURCE"
        }
        markers      = @()
    }

    if ($CopyType -eq "ImageVersion") {
        $payload.versionDescription = $Description
        $payload.versionType = $VersionType
    }
    elseif ($CopyType -eq "Image") {
        $payload.imageName = $ImageName
        $payload.imageDescription = ""
        $payload.versionDescription = ""
        $payload.versionType = $VersionType
        $payload.markers = @( @{ name = "default" } )
    }

    # Convert payload to JSON
    $jsonPayload = $payload | ConvertTo-Json -Depth 4
    Write-Verbose "Image Copy payload - $jsonPayload"

    # API URL
    $cloneUrl = "https://cloud-sg.horizon.omnissa.com/imagemgmt/v1/images/$ImageId/versions/$VersionId/clone?action=$action"

    # Invoke API
    try {
        $response = Invoke-RestMethod -Uri $cloneUrl -Method Post -Body $jsonPayload -Headers $headers -ErrorAction Stop
        return $response
    }
    catch {
        Write-Host -ForegroundColor Red -BackgroundColor Black "Copy-HCSImage: Unable to clone image or version."
        Write-Host $_.Exception.Message
    }
}

function Optimize-HCSImage {
    <#
    .SYNOPSIS
        Optimize an image version VM in HCS.

    .DESCRIPTION
        The Optimize-HCSImage cmdlet optimizes a specific image version VM. It accepts
        pipeline input from Get-HCSImageVersion and makes a POST request to the optimize endpoint.

    .PARAMETER OrgId
        Long organization ID. If omitted the value is derived from the current access token.

    .PARAMETER ImageId
        ID of the image stream.

    .PARAMETER VersionId
        ID of the image version to optimize.

    .PARAMETER InputObject
        Pipeline input object containing ImageId, VersionId, and/or OrgId properties.

    .EXAMPLE
        # Basic optimize operation
        Optimize-HCSImage -OrgId <org> -ImageId <imgId> -VersionId <verId>

    .EXAMPLE
        # Pipeline from Get-HCSImageVersion
        Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | Optimize-HCSImage
    #>

    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $ImageId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $VersionId,

        [Parameter(ValueFromPipeline = $true)]
        [psobject] $InputObject
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
        'Content-Type'  = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Allow ImageId/VersionId from pipeline input
    if (-not $ImageId -and $InputObject) {
        if ($InputObject -is [string]) { $ImageId = $InputObject }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'streamId') { $ImageId = $InputObject.streamId }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'id') { $ImageId = $InputObject.id }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'imageId') { $ImageId = $InputObject.imageId }
    }

    if (-not $VersionId -and $InputObject) {
        if ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'versionId') { $VersionId = $InputObject.versionId }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'version') { $VersionId = $InputObject.version }
    }

    if (-not $OrgId) { Write-Host -ForegroundColor Red "Optimize-HCSImage: OrgId is required."; return }
    if (-not $ImageId) { Write-Host -ForegroundColor Red "Optimize-HCSImage: ImageId is required."; return }
    if (-not $VersionId) { Write-Host -ForegroundColor Red "Optimize-HCSImage: VersionId is required."; return }

    Write-Verbose "Token is valid"

    # Build payload
    $payload = @{
        orgId = $OrgId
    }

    # Convert payload to JSON
    $jsonPayload = $payload | ConvertTo-Json -Depth 2
    Write-Verbose "Optimize payload: $jsonPayload"

    # API URL
    $optimizeUrl = "https://cloud-sg.horizon.omnissa.com/imagemgmt/v1/images/${ImageId}/versions/${VersionId}/optimize-vm"
    Write-Verbose "Optimize API URL: $optimizeUrl"

    # Invoke API
    try {
        $response = Invoke-RestMethod -Uri $optimizeUrl -Method Post -Body $jsonPayload -Headers $headers -ErrorAction Stop
        Write-Verbose "Optimize API Response: $response"
        return $response
    }
    catch {
        if ($_.Exception.Response -and $_.Exception.Response.GetResponseStream) {
            $reader  = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            $errBody = $reader.ReadToEnd()
            try {
                $errObj  = $errBody | ConvertFrom-Json -ErrorAction Stop
                $status  = if ($errObj.status) { $errObj.status } else { $_.Exception.Response.StatusCode.ToString() }
                $lines   = @()
                if ($errObj.errors) {
                    foreach ($e in $errObj.errors) {
                        $lines += ("{0}{1}{2}" -f
                            $(if ($e.detail) { $e.detail } else { $e.message }),
                            $(if ($e.code) { " [Code: " } else { "" }),
                            $(if ($e.code) { "$($e.code)]" } else { "" })
                        )
                    }
                }
                Write-Host -ForegroundColor Red "Optimize-HCSImage: HTTP $status"
                if ($lines.Count -gt 0) { Write-Host -ForegroundColor Red ($lines -join "`n") }
                else { Write-Host -ForegroundColor Red $errBody }
            }
            catch {
                Write-Host -ForegroundColor Red "Optimize-HCSImage: Unable to optimize image version - $errBody"
            }
        }
        else {
            Write-Host -ForegroundColor Red "Optimize-HCSImage: Unable to optimize image version"
            Write-Host $_.Exception.Message
        }
    }
}



function Set-HCSImageMarker {
    <#
    .SYNOPSIS
        Set/update a marker on an image version in HCS.

    .DESCRIPTION
        The Set-HCSImageMarker cmdlet sets or updates a valid marker on a specific image version.
        The MarkerId must be valid and retrieved from Get-HCSImageMarkers. Accepts pipeline input
        from Get-HCSImageVersion.

    .PARAMETER OrgId
        Long organization ID. If omitted the value is derived from the current access token.

    .PARAMETER ImageId
        ID of the image stream.

    .PARAMETER VersionId
        ID of the image version to update.

    .PARAMETER MarkerId
        Mandatory. The marker ID to set on the image version. Retrieve using:
        Get-HCSImageMarkers -ImageId <ImageId> -MarkerId <MarkerId>

    .PARAMETER InputObject
        Pipeline input object containing ImageId, VersionId, and/or OrgId properties.

    .EXAMPLE
        # First, find available markers for your image
        Get-HCSImageMarkers -ImageId <ImageId>

        # Then set a marker using its ID
        Set-HCSImageMarker -OrgId <org> -ImageId <imgId> -VersionId <verId> -MarkerId <markerId>

    .EXAMPLE
        # Validate marker exists before setting
        Get-HCSImageMarkers -ImageId 6889c28fd6e0296f9ba176bc -MarkerId 6889f9bd3569190af386a6af

        # Set the marker
        Set-HCSImageMarker -OrgId <org> -ImageId 6889c28fd6e0296f9ba176bc -VersionId 69959f211fe328b0d18c5297 -MarkerId 6889f9bd3569190af386a6af

    .EXAMPLE
        # Pipeline from Get-HCSImageVersion
        Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | Set-HCSImageMarker -MarkerId <markerId>
    #>

    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    Param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $ImageId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $VersionId,

        [Parameter(Mandatory = $true)]
        [string] $MarkerId,

        [Parameter(ValueFromPipeline = $true)]
        [psobject] $InputObject
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
        'Content-Type'  = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    if (-not $OrgId) {
        Write-Host -ForegroundColor Red "Set-HCSImageMarker: OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Allow ImageId/VersionId from pipeline input
    if (-not $ImageId -and $InputObject) {
        if ($InputObject -is [string]) { $ImageId = $InputObject }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'streamId') { $ImageId = $InputObject.streamId }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'id') { $ImageId = $InputObject.id }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'imageId') { $ImageId = $InputObject.imageId }
    }

    if (-not $VersionId -and $InputObject) {
        if ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'versionId') { $VersionId = $InputObject.versionId }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'version') { $VersionId = $InputObject.version }
    }

    if (-not $ImageId) { Write-Host -ForegroundColor Red "Set-HCSImageMarker: ImageId is required."; return }
    if (-not $VersionId) { Write-Host -ForegroundColor Red "Set-HCSImageMarker: VersionId is required."; return }
    if (-not $MarkerId) { Write-Host -ForegroundColor Red "Set-HCSImageMarker: MarkerId is mandatory."; return }

    Write-Verbose "Token is valid"

    # --- Validate MarkerId by fetching marker details ---
    Write-Verbose "Validating MarkerId '$MarkerId' for image '$ImageId'..."
    
    try {
        $markerDetails = Get-HCSImageMarkers -OrgId $OrgId -ImageId $ImageId -MarkerId $MarkerId -ErrorAction Stop
        Write-Verbose "Marker validated successfully"
        Write-Verbose "Marker details: $($markerDetails | ConvertTo-Json -Depth 5)"
    }
    catch {
        Write-Host -ForegroundColor Red "Set-HCSImageMarker: MarkerId '$MarkerId' is not valid for image '$ImageId'"
        Write-Host -ForegroundColor Red "Use 'Get-HCSImageMarkers -ImageId $ImageId' to find valid markers"
        Write-Host $_.Exception.Message
        return
    }

    # --- Build payload from marker details ---
    # The payload should contain the marker information
    $payload = @{
        markerId = $markerDetails
    }

    # If marker details contain additional fields, include them
    if ($markerDetails.PSObject.Properties) {
        foreach ($prop in $markerDetails.PSObject.Properties) {
            if ($prop.Name -ne 'id' -and -not $payload.ContainsKey($prop.Name)) {
                $payload[$prop.Name] = $prop.Value
            }
        }
    }

    # Convert payload to JSON
    $jsonPayload = $payload | ConvertTo-Json -Depth 5
    Write-Verbose "Set marker payload: $jsonPayload"

    # --- Confirmation prompt ---
    $confirmMsg = "Set marker '$MarkerId' on image version '$VersionId' from image '$ImageId'?"
    if ($PSCmdlet.ShouldProcess("$ImageId/$VersionId", "Set-HCSImageMarker")) {
        Write-Verbose "User confirmed marker update"
    }
    else {
        Write-Host "Marker update cancelled."
        return
    }

    # --- Submit PATCH request ---
    $patchUrl = "https://cloud-sg.horizon.omnissa.com/imagemgmt/v1/images/${ImageId}/versions/${VersionId}"
    Write-Verbose "Set marker API URL: $patchUrl"

    try {
        $response = Invoke-RestMethod -Uri $patchUrl -Method Patch -Body $jsonPayload -Headers $headers -ErrorAction Stop
        Write-Host -ForegroundColor Green "Set-HCSImageMarker: Marker successfully updated."
        Write-Verbose "PATCH response: $response"
        return $response
    }
    catch {
        $statusCode = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.Value__ } else { "Unknown" }
        
        # Handle error response
        if ($_.Exception.Response -and $_.Exception.Response.GetResponseStream) {
            $reader  = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            $errBody = $reader.ReadToEnd()
            try {
                $errObj  = $errBody | ConvertFrom-Json -ErrorAction Stop
                $status  = if ($errObj.status) { $errObj.status } else { $statusCode.ToString() }
                $lines   = @()
                if ($errObj.errors) {
                    foreach ($e in $errObj.errors) {
                        $lines += ("{0}{1}{2}" -f
                            $(if ($e.detail) { $e.detail } else { $e.message }),
                            $(if ($e.code) { " [Code: " } else { "" }),
                            $(if ($e.code) { "$($e.code)]" } else { "" })
                        )
                    }
                }
                Write-Host -ForegroundColor Red "Set-HCSImageMarker: HTTP $status"
                if ($lines.Count -gt 0) { Write-Host -ForegroundColor Red ($lines -join "`n") }
                else { Write-Host -ForegroundColor Red $errBody }
            }
            catch {
                Write-Host -ForegroundColor Red "Set-HCSImageMarker: Unable to set marker - $errBody"
            }
        }
        else {
            Write-Host -ForegroundColor Red "Set-HCSImageMarker: Unable to set marker"
            Write-Host $_.Exception.Message
        }
    }
}

function Set-HCSImageAgentMetadata {
    <#
    .SYNOPSIS
        Set Horizon Agent metadata/features on an image version in HCS.

    .DESCRIPTION
        The Set-HCSImageAgentMetadata cmdlet sets or updates the Horizon Agent metadata and features
        on a specific image version. Customers can customize the features array based on their
        requirements or copy settings from another image version. Accepts pipeline input from
        Get-HCSImageVersion.

    .PARAMETER OrgId
        Long organization ID. If omitted the value is derived from the current access token.

    .PARAMETER ImageId
        ID of the image stream.

    .PARAMETER VersionId
        ID of the image version to update.

    .PARAMETER Features
        Array of Horizon Agent features to include. Available features:
        'AvAgentInstall', 'ClientDriveRedirection', 'Core', 'DEM', 'HelpDesk', 'GEOREDIR',
        'PerfTracker', 'PrintRedir', 'RDP', 'RDSH3D', 'RTAV', 'ScannerRedirection', 'SDOSensor',
        'SmartCard', 'SerialPortRedirection', 'TSMMR', 'URLRedirection', 'USB'

    .PARAMETER InputObject
        Pipeline input object containing ImageId, VersionId, and/or OrgId properties.

    .EXAMPLE
        # Set agent features on an image version
        Set-HCSImageAgentMetadata -OrgId <org> -ImageId <imgId> -VersionId <verId> `
            -Features @('DEM', 'ClientDriveRedirection', 'PerfTracker', 'HelpDesk', 'RTAV', 'PrintRedir')

    .EXAMPLE
        # Set all available features
        Set-HCSImageAgentMetadata -OrgId <org> -ImageId <imgId> -VersionId <verId> `
            -Features @('AvAgentInstall', 'ClientDriveRedirection', 'Core', 'DEM', 'HelpDesk', 'GEOREDIR', `
                       'PerfTracker', 'PrintRedir', 'RDP', 'RDSH3D', 'RTAV', 'ScannerRedirection', 'SDOSensor', `
                       'SmartCard', 'SerialPortRedirection', 'TSMMR', 'URLRedirection', 'USB')

    .EXAMPLE
        # Copy features from another image version and apply to current version
        $sourceMetadata = Get-HCSImageVersion -OrgId <org> -ImageId <sourceImgId> -VersionId <sourceVerId>
        $features = $sourceMetadata.horizonAgentMetaData.features
        Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | `
            Set-HCSImageAgentMetadata -Features $features

    .EXAMPLE
        # Pipeline from Get-HCSImageVersion
        Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | `
            Set-HCSImageAgentMetadata -Features @('DEM', 'RTAV')
    #>

    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    Param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $ImageId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $VersionId,

        [Parameter(Mandatory = $true)]
        [string[]] $Features,

        [Parameter(ValueFromPipeline = $true)]
        [psobject] $InputObject
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
        'Content-Type'  = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    if (-not $OrgId) {
        Write-Host -ForegroundColor Red "Set-HCSImageAgentMetadata: OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Allow ImageId/VersionId from pipeline input
    if (-not $ImageId -and $InputObject) {
        if ($InputObject -is [string]) { $ImageId = $InputObject }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'streamId') { $ImageId = $InputObject.streamId }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'id') { $ImageId = $InputObject.id }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'imageId') { $ImageId = $InputObject.imageId }
    }

    if (-not $VersionId -and $InputObject) {
        if ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'versionId') { $VersionId = $InputObject.versionId }
        elseif ($InputObject.PSObject -and $InputObject.PSObject.Properties.Name -contains 'version') { $VersionId = $InputObject.version }
    }

    if (-not $ImageId) { Write-Host -ForegroundColor Red "Set-HCSImageAgentMetadata: ImageId is required."; return }
    if (-not $VersionId) { Write-Host -ForegroundColor Red "Set-HCSImageAgentMetadata: VersionId is required."; return }
    if (-not $Features -or $Features.Count -eq 0) { Write-Host -ForegroundColor Red "Set-HCSImageAgentMetadata: Features array is required."; return }

    Write-Verbose "Token is valid"
    Write-Verbose "Setting agent metadata with features: $($Features -join ', ')"

    # --- Build payload with Horizon Agent metadata ---
    $payload = @{
        horizonAgentMetaData = @{
            features = @($Features)
        }
    }

    # Convert payload to JSON
    $jsonPayload = $payload | ConvertTo-Json -Depth 5
    Write-Verbose "Set agent metadata payload: $jsonPayload"

    # --- Confirmation prompt ---
    $confirmMsg = "Set Horizon Agent metadata with $($Features.Count) features on image version '$VersionId'?"
    if ($PSCmdlet.ShouldProcess("$ImageId/$VersionId", "Set-HCSImageAgentMetadata")) {
        Write-Verbose "User confirmed metadata update"
    }
    else {
        Write-Host "Agent metadata update cancelled."
        return
    }

    # --- Submit PATCH request ---
    $patchUrl = "https://cloud-sg.horizon.omnissa.com/imagemgmt/v1/images/${ImageId}/versions/${VersionId}"
    Write-Verbose "Set agent metadata API URL: $patchUrl"

    try {
        $response = Invoke-RestMethod -Uri $patchUrl -Method Patch -Body $jsonPayload -Headers $headers -ErrorAction Stop
        Write-Host -ForegroundColor Green "Set-HCSImageAgentMetadata: Agent metadata successfully updated with $($Features.Count) features."
        Write-Verbose "PATCH response: $response"
        return $response
    }
    catch {
        $statusCode = if ($_.Exception.Response) { $_.Exception.Response.StatusCode.Value__ } else { "Unknown" }
        
        # Handle error response
        if ($_.Exception.Response -and $_.Exception.Response.GetResponseStream) {
            $reader  = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            $errBody = $reader.ReadToEnd()
            try {
                $errObj  = $errBody | ConvertFrom-Json -ErrorAction Stop
                $status  = if ($errObj.status) { $errObj.status } else { $statusCode.ToString() }
                $lines   = @()
                if ($errObj.errors) {
                    foreach ($e in $errObj.errors) {
                        $lines += ("{0}{1}{2}" -f
                            $(if ($e.detail) { $e.detail } else { $e.message }),
                            $(if ($e.code) { " [Code: " } else { "" }),
                            $(if ($e.code) { "$($e.code)]" } else { "" })
                        )
                    }
                }
                Write-Host -ForegroundColor Red "Set-HCSImageAgentMetadata: HTTP $status"
                if ($lines.Count -gt 0) { Write-Host -ForegroundColor Red ($lines -join "`n") }
                else { Write-Host -ForegroundColor Red $errBody }
            }
            catch {
                Write-Host -ForegroundColor Red "Set-HCSImageAgentMetadata: Unable to set agent metadata - $errBody"
            }
        }
        else {
            Write-Host -ForegroundColor Red "Set-HCSImageAgentMetadata: Unable to set agent metadata"
            Write-Host $_.Exception.Message
        }
    }
}

function Publish-HCSImage {
    <#
    .SYNOPSIS
        Publish an image version in HCS.

    .DESCRIPTION
        The Publish-HCSImage cmdlet publishes an existing optimized image version to one or more
        provider edges. All parameters other than OrgId, ImageId and VersionId are optional and
        have sensible defaults. The function accepts pipeline input from Get-HCSImageVersion.

    .PARAMETER OrgId
        Long organization ID. If omitted the value is derived from the current access token.

    .PARAMETER ImageId
        ID of the image stream to publish.

    .PARAMETER VersionId
        ID of the image version to publish.

    .PARAMETER Description
        Optional description for the publish operation.

    .PARAMETER EnablePublishErrorRecovery
        When $true the temporary import VM is preserved in Azure if publish fails, allowing
        manual recovery. Maps to publishWithResiliency in the API payload. Default: $false.

    .PARAMETER ValidateImage
        When $true a temporary Studio pool is spun up on a preferred subnet to validate agent
        connectivity before the publish completes. Default: $false.

    .PARAMETER DestinationEdges
        Controls replica distribution.
          SourceOnly – publish only to the source provider (no replicas).
          Multiple   – replicate to all other Azure provider edges (default).

    .PARAMETER HorizonAgentFeatures
        List of Horizon Agent features to install. Defaults to the standard set:
        DEM, ClientDriveRedirection, PerfTracker, HelpDesk, RTAV, PrintRedir.
        Pass the full set to include all available features:
        DEM, AvAgentInstall, ClientDriveRedirection, PerfTracker, HelpDesk, RTAV,
        PrintRedir, GEOREDIR, SmartCard, USB, URLRedirection, SerialPortRedirection,
        ScannerRedirection, SDOSensor.

    .EXAMPLE
        # Basic publish – replicate to all edges with defaults
        Publish-HCSImage -OrgId <org> -ImageId <imgId> -VersionId <verId>

    .EXAMPLE
        # Pipeline from Get-HCSImageVersion
        Get-HCSImageVersion -OrgId <org> -ImageId <imgId> -VersionId <verId> | Publish-HCSImage

    .EXAMPLE
        # Publish with error recovery enabled, source provider only
        Publish-HCSImage -OrgId <org> -ImageId <imgId> -VersionId <verId> -EnablePublishErrorRecovery $true -DestinationEdges SourceOnly

    .EXAMPLE
        # Publish with all Horizon Agent features
        Publish-HCSImage -OrgId <org> -ImageId <imgId> -VersionId <verId> `
            -HorizonAgentFeatures @('DEM','AvAgentInstall','ClientDriveRedirection','PerfTracker','HelpDesk','RTAV','PrintRedir','GEOREDIR','SmartCard','USB','URLRedirection','SerialPortRedirection','ScannerRedirection','SDOSensor')

    .PARAMETER DestinationEdges
        Controls replica distribution.
          SourceOnly – publish only to the source provider (no replicas).
          Multiple   – replicate to all other Azure provider edges (default).

    .PARAMETER EnablePublishErrorRecovery
        When $true the temporary import VM is preserved on publish failure. Default: $false.

    .PARAMETER ValidateImage
        When $true, a temporary Studio pool is created on a preferred subnet (selected in the provider section) to validate agent
        connectivity before completing the publish. Default: $false.

    .PARAMETER Description
        Optional description for this publish version.

    .PARAMETER HorizonAgentFeatures
        Horizon Agent features to install. 
        Default: DEM, ClientDriveRedirection, PerfTracker,HelpDesk, RTAV, PrintRedir.
        All Features : 'DEM','AvAgentInstall','ClientDriveRedirection','PerfTracker','HelpDesk','RTAV','PrintRedir','GEOREDIR','SmartCard','USB','URLRedirection','SerialPortRedirection','ScannerRedirection','SDOSensor'
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    Param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $ImageId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string] $VersionId,

        [Parameter(ValueFromPipeline = $true)]
        [psobject] $InputObject,

        [Parameter()]
        [string] $Description = '',

        [Parameter()]
        [bool] $EnablePublishErrorRecovery = $false,

        [Parameter()]
        [bool] $ValidateImage = $false,

        [Parameter()]
        [ValidateSet('SourceOnly', 'Multiple')]
        [string] $DestinationEdges = 'Multiple',

        [Parameter()]
        [string[]] $HorizonAgentFeatures = @('DEM', 'ClientDriveRedirection', 'PerfTracker', 'HelpDesk', 'RTAV', 'PrintRedir')
    )

    begin {
        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'Accept'        = 'application/json'
            'Content-Type'  = 'application/json'
        }

        # Token validity check
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
            Write-Host -ForegroundColor Yellow "Token expired — renew using Get-HCSAccessToken and run again."
            return
        }
        Write-Verbose "Token is valid"
    }

    process {
        # --- Pipeline input resolution ---
        if ($InputObject) {
            if (-not $ImageId) {
                if ($InputObject.PSObject.Properties.Name -contains 'streamId') { $ImageId = $InputObject.streamId }
                Write-Verbose "ImageId resolved from pipeline input: $ImageId"
            }
            if (-not $VersionId) {
                if ($InputObject.PSObject.Properties.Name -contains 'versionId') { $VersionId = $InputObject.versionId }
                elseif ($InputObject.PSObject.Properties.Name -contains 'id') { $VersionId = $InputObject.id }
                Write-Verbose "VersionId resolved from pipeline input: $VersionId"
            }
            if (-not $OrgId -and $InputObject.PSObject.Properties.Name -contains 'orgId') { $OrgId = $InputObject.orgId }
        }

        # --- OrgId resolution ---
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) { $OrgId = $tokenOrg; Write-Verbose "OrgId derived from token: $OrgId" }
            else { Write-Host -ForegroundColor Red "Publish-HCSImage: OrgId is required. Provide -OrgId or pipe an object with orgId."; return }
        }
        else { Write-Verbose "Using OrgId: $OrgId" }

        if (-not $ImageId)   { Write-Host -ForegroundColor Red "Publish-HCSImage: ImageId is required."; return }
        if (-not $VersionId) { Write-Host -ForegroundColor Red "Publish-HCSImage: VersionId is required."; return }

        # --- Get image version name ---
        try {
            $imgVerDetails = Get-HCSImageVersion -OrgId $OrgId -ImageId $ImageId -VersionId $VersionId -ErrorAction Stop
            Write-Verbose "Image version details retrieved -  $($imgVerDetails | ConvertTo-Json -Depth 5)"
            $versionName   = $imgVerDetails.name
            Write-Verbose "Publishing version $versionName "
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "Publish-HCSImage: Unable to retrieve image version details - $($_.Exception.Message)"
            return
        }

        # --- Build replicas list ---
        $replicasList = @()
        if ($DestinationEdges -eq 'Multiple') {
            try {
                Write-Verbose "DestinationEdges=Multiple — building replica list from available Azure provider edges."
                $copyInfo = Get-HCSImageCopies -OrgId $OrgId -ImageId $ImageId -VersionId $VersionId -LimitedOutput $true -ErrorAction Stop
                Write-Verbose "Image copy info retrieved for replica lookup. copyInfo=$($copyInfo | ConvertTo-Json -Depth 5)"
                $srcProviderId = $copyInfo.providerInstanceId
                Write-Verbose "Source provider instance ID: $srcProviderId"
                $edgeProviders  = Get-HCSProvider -OrgId $OrgId  -ErrorAction Stop |
                    Where-Object { $null -ne $_.edgeDeploymentId -and $_.id -ne $srcProviderId }
                foreach ($p in $edgeProviders) {
                    $replicasList += @{
                        edgeDeploymentId   = $p.edgeDeploymentId
                        providerInstanceId = $p.id
                        providerLabel      = $p.providerLabel
                    }
                }
                Write-Verbose "Replica edges found: $($replicasList.Count)"
                Write-Verbose "Replica list: $($replicasList | ConvertTo-Json -Depth 5)"
            }
            catch {
                Write-Warning "Publish-HCSImage: Could not build replica list — $($_.Exception.Message). Proceeding without replicas."
            }
        }
        else {
            Write-Verbose "DestinationEdges=SourceOnly — no replicas will be added."
        }

        # --- Validation network (only needed when ValidateImage=$true) ---
        $validationInfraList = @()
        if ($ValidateImage) {
            try {
                Write-Verbose "ValidateImage=$true — attempting to find a preferred network for validation."
                if (-not $srcProviderId) {
                    $copyInfo      = Get-HCSImageCopies -OrgId $OrgId -ImageId $ImageId -VersionId $VersionId -LimitedOutput $true -ErrorAction Stop
                    Write-Verbose "Image copy info retrieved for validation network lookup."
                    $srcProviderId = $copyInfo.providerInstanceId
                    Write-Verbose "Source provider for validation: $srcProviderId"
                }
                $prefNetworks = (Get-HCSNetworks -OrgId $OrgId -ProviderInstanceId $srcProviderId -Preffered $true -ErrorAction Stop).desktop
                Write-Verbose "Preferred networks retrieved for provider $srcProviderId - $($prefNetworks.Count) found."
                if ($prefNetworks) {
                    $validationInfraList = @($prefNetworks[(Get-Random -Maximum ([array]$prefNetworks).Count)])
                    Write-Verbose "Validation network selected for ValidateImage."
                }
            }
            catch {
                Write-Warning "Publish-HCSImage: Could not retrieve preferred networks for ValidateImage — $($_.Exception.Message). Proceeding without validation network."
            }
        }

        # --- Build payload (correct nested structure) ---
        $payload = @{
            orgId         = $OrgId
            description   = $Description
            versionName   = $versionName
            providerLabel = 'AZURE'
            options       = @{
                horizonAgent = @{
                    installHorizonAgent = $true
                    features            = $HorizonAgentFeatures
                }
                applicationScan = @{
                    appScanDetails = @{
                        infrastructureResourceList = @()
                    }
                }
                publishWithResiliency          = $EnablePublishErrorRecovery
                osCustomizations               = @('DisableWindowsUpdate', 'RemoveAppXPackages')
                validateImage                  = $ValidateImage
                validationInfraResourceDetails = @{
                    infrastructureResourceList = $validationInfraList
                }
            }
            replicas      = $replicasList
        }

        $jsonPayload = $payload | ConvertTo-Json -Depth 8
        Write-Verbose "Publish payload:`n$jsonPayload"

        # --- Submit ---
        $publishUrl = "https://cloud-sg.horizon.omnissa.com/imagemgmt/v1/images/$ImageId/versions/${VersionId}?action=publish"
        Write-Verbose "Publish API URL: $publishUrl"
        if ($PSCmdlet.ShouldProcess("$ImageId/$VersionId", "Publish-HCSImage")) {
            try {
                $response = Invoke-RestMethod -Uri $publishUrl -Method Post -Body $jsonPayload -Headers $headers -ErrorAction Stop
                return $response
            }
            catch {
                if ($_.Exception.Response -and $_.Exception.Response.GetResponseStream) {
                    $reader  = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                    $errBody = $reader.ReadToEnd()
                    try {
                        $errObj  = $errBody | ConvertFrom-Json -ErrorAction Stop
                        $status  = if ($errObj.status) { $errObj.status } else { $_.Exception.Response.StatusCode.ToString() }
                        $lines   = @()
                        if ($errObj.errors) {
                            foreach ($e in $errObj.errors) {
                                $lines += ("{0}{1}{2}" -f
                                    ($(if ($e.code) { "[$($e.code)] " } else { '' })),
                                    $(if ($e.message) { $e.message } else { '' }),
                                    $(if ($e.detail)  { " - $($e.detail)" } else { '' }))
                            }
                        }
                        elseif ($errObj.message) { $lines += $errObj.message }
                        $summary = if ($lines.Count -gt 0) { $lines -join "`n" } else { $errBody }
                        Write-Host -ForegroundColor Red -BackgroundColor Black "Publish-HCSImage: Publish failed (HTTP $status)"
                        Write-Host $summary
                    }
                    catch {
                        Write-Host -ForegroundColor Red -BackgroundColor Black "Publish-HCSImage: Publish failed"
                        Write-Host $errBody
                    }
                }
                else {
                    Write-Host -ForegroundColor Red -BackgroundColor Black "Publish-HCSImage: Publish failed"
                    Write-Host $_.Exception.Message
                }
            }
        }
    }
}

function New-HCSImage {
    <#
    .SYNOPSIS
        Import a new marketplace or custom Azure image into HCS imagemgmt.

    .DESCRIPTION
        Creates an image stream in the HCS imagemgmt service by importing an
        Azure Marketplace, SIG, custom VM, or existing View image. The cmdlet
        validates provided network and VM size parameters against the provider
        instance (via `Get-HCSNetworks`, `Get-HCSSubnets`, and `Get-HCSAzureVmSkus`),
        resolves and validates SKU identifiers against the provider catalog,
        and canonicalizes metadata (Publisher, Offer, Version, OsType,
        IsMultiSession, GenerationType, OsDisplayName) when a catalog match is
        found. Use `-ResolveOnly` to emit the resolved metadata without
        submitting the import.

    .PARAMETER OrgId
        The long organization id to use for API calls. If omitted the cmdlet
        will attempt to derive the org id from the current `$env:HCSAccessToken`.

    .PARAMETER ProviderInstanceId
        Horizon provider instance id for the target Azure subscription.

    .PARAMETER ProviderLabel
        Provider label (defaults to 'AZURE').

    .PARAMETER ImageSource
        Source type for the import. Supported values: `AZURE_MARKET_PLACE`,
        `AZURE_SIG`, `AZURE_CUSTOM_VM`, `VIEW_IMAGES`. The cmdlet primarily
        constructs a Marketplace-shaped payload; other sources are scaffolded.

    .PARAMETER ImageName
        Human-friendly image name shown in the HCS UI (General Information).

    .PARAMETER ImageDescription
        Optional description for the image import.

    .PARAMETER Markers
        Array of marker names to attach to the image (default: 'default').

    .PARAMETER VersionType
        Version type for the image stream. Currently only `MAJOR` is supported.

    .PARAMETER VersionSource
        Internal version source string used for import. Defaults to '0.0'.

    .PARAMETER GpuType
        GPU type for imported VM images. Allowed values: `NONE`, `AMD`,
        `NVIDIA` (default `NONE`).

    .PARAMETER OsDisplayName
        Display string for the operating system (shown in the UI), e.g.
        'Windows 11 Enterprise multi-session, 25H2, Gen2'. If a catalog entry
        is matched this value may be overridden with the provider's display
        name.

    .PARAMETER OsType
        `WINDOWS` or `LINUX` (default `WINDOWS`). May be canonicalized from
        the provider catalog when available.

    .PARAMETER GenerationType
        Marketplace generation value (`V1` or `V2`).

    .PARAMETER LicenseType
        Marketplace license type, e.g. `Windows_Client` or `Windows_Server`.

    .PARAMETER Publisher
        Marketplace publisher id (e.g., `microsoftwindowsdesktop`). This may
        be auto-populated from the provider catalog when a SKU match is found.

    .PARAMETER Offer
        Marketplace offer id (e.g., `windows-11`). This may be auto-populated
        from the provider catalog when a SKU match is found.

    .PARAMETER Sku
        Marketplace SKU identifier or shorthand (e.g., `win11-25h2-avd` or
        `W11-25H2`). The cmdlet attempts to resolve aliases and shorthand
        values against the provider catalog and will throw if no match is
        found.

    .PARAMETER Version
        Marketplace version string (example: 26200.7462.251207). May be
        overridden by the provider catalog value.

    .PARAMETER VmSize
        Azure VM size to use for the import VM (example: `Standard_D2_v5`).
        The cmdlet validates this value using `Get-HCSAzureVmSkus` and will fail
        if the size is not supported.

    .PARAMETER VNetId
        Full ARM resource id of the virtual network to use for the import VM,
        e.g. `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}`.
        The cmdlet validates this id against the provider's preferred
        networks (via `Get-HCSNetworks -Preffered $true`).

    .PARAMETER SubnetId
        Full ARM resource id of the subnet to use for the import VM,
        e.g. `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}/subnets/{subnet}`.
        The cmdlet validates the subnet is present under the provided VNet
        (via `Get-HCSSubnets`).

    .PARAMETER SecurityType
        Boot/security profile type for the VM (`Standard` or `TrustedLaunch`).

    .PARAMETER SecureBootEnabled
        Enable UEFI Secure Boot for the import VM (default: `$true`).

    .PARAMETER VTpmEnabled
        Enable vTPM for the import VM (default: `$true`).

    .PARAMETER AdminUsername
        Local administrator username to set on the import VM.

    .PARAMETER AdminPassword
        SecureString password for the admin account. The cmdlet converts the
        SecureString to a char array as required by the API.

    .PARAMETER CreatePublicIp
        If set `$true` a public IP will be created for the temporary import VM.

    .PARAMETER OpenSSHPort
        If `$true` the SSH port will be opened on the import VM.

    .PARAMETER IsMultiSession
        Indicates whether the image is a multi-session OS image (default:
        `$true`). This may be canonicalized from the provider catalog when
        a SKU match is found.

    .PARAMETER ResolveOnly
        When specified the cmdlet resolves SKU and canonical metadata from the
        provider catalog and emits a PSCustomObject with the resolved values
        instead of submitting the import request.

    .EXAMPLE
        # Dry-run resolve of a marketplace SKU
        New-HCSImage -OrgId <org> -ProviderInstanceId <prov> -ImageName "W11-IMG" -Sku W11-25H2 -ResolveOnly

    .EXAMPLE
        # Import a Windows 11 image with explicit VNet and Subnet ARM IDs
        New-HCSImage -OrgId <org> -ProviderInstanceId <prov> -ImageName "W11-IMG" -Publisher microsoftwindowsdesktop -Offer windows-11 -Sku win11-25h2-avd -Version 26200.7462.251207 -VmSize Standard_D2_v5 -VNetId "/subscriptions/.../virtualNetworks/HCS_VNET" -SubnetId "/subscriptions/.../subnets/HCS_Subnet" -AdminUsername admin -AdminPassword (ConvertTo-SecureString 'P@ssw0rd' -AsPlainText -Force)

    .EXAMPLE
        # Import using shorthand SKU and let the cmdlet canonicalize metadata
        New-HCSImage -OrgId <org> -ProviderInstanceId <prov> -ImageName "W11-IMG" -Sku W11-25H2 -AdminUsername admin -AdminPassword (Read-Host -AsSecureString)

    .NOTES
        The cmdlet requires a valid access token available in `$env:HCSAccessToken`.
        If token expiry is close the cmdlet will ask you to renew the token.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(

        # ----- Destination / Horizon metadata -----
        [Parameter(Mandatory)]
        [string] $OrgId,

        [Parameter(Mandatory, HelpMessage = 'Horizon provider instance ID for Azure')]
        [string] $ProviderInstanceId,

        [Parameter()]
        [ValidateSet('AZURE')]
        [string] $ProviderLabel = 'AZURE',

        # ----- New: Image Source selector -----
        [Parameter()]
        [ValidateSet('AZURE_MARKET_PLACE','AZURE_SIG','AZURE_CUSTOM_VM','VIEW_IMAGES', IgnoreCase=$true)]
        [string] $ImageSource = 'AZURE_MARKET_PLACE',

        # ----- Stream (image) metadata -----
        [Parameter(Mandatory, HelpMessage = 'Image Name (UI: General Information > Image Name)')]
        [string] $ImageName,

        [Parameter(HelpMessage = 'Optional description')]
        [string] $ImageDescription,

        [Parameter()]
        [string[]] $Markers = @('default'),

        [Parameter()]
        [ValidateSet('MAJOR')]
        [string] $VersionType = 'MAJOR',

        [Parameter()]
        [string] $VersionSource = '0.0',

        [ValidateSet('NONE','AMD','NVIDIA', IgnoreCase=$true)]
        [Parameter()]
        [string] $GpuType = 'NONE',

        # ----- OS metadata (display in UI) -----
        [Parameter(Mandatory = $false, HelpMessage = 'Display string, e.g. "Windows 11 Enterprise multi-session, 25H2, Gen2"')]
        [string] $OsDisplayName,

        [Parameter()]
        [ValidateSet('WINDOWS','LINUX')]
        [string] $OsType = 'WINDOWS',

        # ----- Marketplace selection (assetDetails.data) -----
        [Parameter()]
        [ValidateSet('V1','V2')]
        [string] $GenerationType = 'V2',

        [Parameter()]
        [ValidateSet('Windows_Client','Windows_Server')]
        [string] $LicenseType = 'Windows_Client',

        [Parameter(Mandatory=$false, HelpMessage = 'Marketplace publisher ID, e.g. microsoftwindowsdesktop')]
        [string] $Publisher,  # e.g., microsoftwindowsdesktop

        [Parameter(Mandatory=$false, HelpMessage = 'Marketplace offer ID, e.g. windows-11')]
        [string] $Offer,      # e.g., windows-11

        [Parameter(Mandatory)]
        [ValidateSet(
            '9_6','96-gen2','22_04-lts','22_04-lts-gen2','server-gen1','server',
            'win10-22h2-avd','win10-22h2-avd-g2','win10-22h2-ent','win10-22h2-ent-g2',
            'win11-22h2-avd','win11-23h2-avd','win11-24h2-avd','win11-25h2-avd',
            'win11-22h2-ent','win11-23h2-ent','win11-24h2-ent','win11-25h2-ent',
            '2016-datacenter','2016-datacenter-gensecond','2019-datacenter','2019-datacenter-gensecond',
            '2022-datacenter','2022-datacenter-g2','2025-datacenter','2025-datacenter-g2',
            'W11-23H2','W11-24H2','W11-25H2',
            IgnoreCase=$true
        )]
        [string] $Sku,        # e.g., win11-25h2-avd or shorthand W11-25H2

        [Parameter(Mandatory=$false, HelpMessage = 'Marketplace version string')]
        [string] $Version,    # e.g., 26200.7462.251207

        [Parameter(Mandatory=$false, HelpMessage = 'Azure VM size for the import VM')]
        [string] $VmSize = 'Standard_D2_v5',     # e.g., Standard_D2_v5

        [Parameter(Mandatory=$false, HelpMessage = 'Provide full ARM resource ID, e.g. /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}')]
        [ValidatePattern('^/subscriptions/')]
        [string] $VNetId,       # ARM resource ID of the VNet

        [Parameter(Mandatory=$false, HelpMessage = 'Provide full ARM resource ID, e.g. /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{vnet}/subnets/{subnet}')]
        [ValidatePattern('^/subscriptions/')]
        [string] $SubnetId,     # ARM resource ID of the Subnet

        [Parameter()]
        [ValidateSet('Standard','TrustedLaunch')]
        [string] $SecurityType = 'TrustedLaunch',

        [Parameter()]
        [bool] $SecureBootEnabled = $true,

        [Parameter()]
        [bool] $VTpmEnabled = $true,

        # ----- VM admin credentials -----
        [Parameter(Mandatory)]
        [string] $AdminUsername,

        [Parameter(Mandatory)]
        [SecureString] $AdminPassword,

        # ----- Options -----
        [Parameter()]
        [bool] $CreatePublicIp = $false,

        [Parameter()]
        [bool] $OpenSSHPort = $false,

        # ----- Misc -----
        [Parameter()]
        [bool] $IsMultiSession = $false,

        [Parameter()]
        [switch] $ResolveOnly
    )

    begin {
        # Ensure access token is available and valid (use environment token)
        if (-not $env:HCSAccessToken) {
            Write-Host -ForegroundColor Red "New-HCSImage: $env:HCSAccessToken not set. Set the environment variable or export a token."
            return
        }
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        $baseUrl = "https://cloud-sg.horizon.omnissa.com"
        write-verbose "Base URL: $baseUrl"
        $Headers = @{ 'Authorization' = "Bearer $env:HCSAccessToken"; 'Content-Type' = 'application/json' }
        $ImportUri = "$baseUrl/imagemgmt/v1/images?action=import"
        write-verbose "Import URI: $ImportUri"

        # Convert SecureString to char[] as required by the API
        $plain = [System.Net.NetworkCredential]::new('', $AdminPassword).Password
        $pwdCharArray = $plain.ToCharArray()

        if (-not $PSBoundParameters.ContainsKey('ImageDescription')) {
            $ImageDescription = ''
        }

        # Map -ImageSource to API sourceStreamType and (optionally) assetDetails.type
        switch ($ImageSource.ToUpper()) {
            'AZURE_MARKET_PLACE' { $sourceStreamType = 'AZURE_MARKET_PLACE'; $assetType = 'AZURE_VM_IN_RG' }
            'AZURE_SIG'          { $sourceStreamType = 'AZURE_SIG'; $assetType = 'AZURE_VM_IN_RG' }
            'AZURE_CUSTOM_VM'    { $sourceStreamType = 'AZURE_CUSTOM_VM'; $assetType = 'AZURE_VM_IN_RG' }
            'VIEW_IMAGES'        { $sourceStreamType = 'VIEW_IMAGES'; $assetType = 'VIEW_IMAGE' }
            default              { throw "Unsupported ImageSource: $ImageSource" }
        }

        # Warn about partially implemented branches
        if ($ImageSource.ToUpper() -ne 'AZURE_MARKET_PLACE') {
            Write-Warning "ImageSource '$ImageSource' is scaffolded. This function currently sends the Marketplace-shaped payload. Share the API sample for '$ImageSource' and I'll finalize the mapping."
        }

        # Lookup catalog entries and validate SKU (strict)
        try {
            Write-Verbose "Looking up SKU '$Sku' in provider catalog (ProviderInstanceId: $ProviderInstanceId)..."
            $catalog = Get-HCSImageResources -ProviderType AZURE -SourceStream $sourceStreamType -ProviderInstanceId $ProviderInstanceId -Page 0 -Size 1000 -Sort asc
        }
        catch {
            throw "New-HCSImage: Failed to query provider catalog: $($_.Exception.Message)"
        }
        $match = $null
        if ($catalog) {
            # Exact SKU match or id-based match with safe boundaries to avoid accidental substring matches
            $escapedSku = [regex]::Escape($Sku)
            $idPattern = "(?i)(^|[^A-Za-z0-9])$escapedSku($|[^A-Za-z0-9])"
            $match = $catalog | Where-Object {
                ($_.imageSourceData -and $_.imageSourceData.sku -and ($_.imageSourceData.sku -ieq $Sku)) -or
                ($_.id -and ($_.id -match $idPattern))
            } | Select-Object -First 1
        }

        # Support shorthand and alias SKUs (RHEL, Windows Server, Ubuntu, Win11 shorthand)
        if (-not $match) {
            $upper = $Sku.ToUpper()

            $skuAliases = @{
                '9_6' = 'RHEL96'
                '96-GEN2' = 'RHEL96-g2'
                'WS2016-DC' = '2016-datacenter'
                'WS2016-DC-G2' = '2016-datacenter-gensecond'
                'WS2019-DC' = '2019-datacenter'
                'WS2019-DC-G2' = '2019-datacenter-gensecond'
                'WS2022-DC' = '2022-datacenter'
                'WS2022-DC-G2' = '2022-datacenter-g2'
                'WS2025-DC' = '2025-datacenter'
                'WS2025-DC-G2' = '2025-datacenter-g2'
                'UB2204-LTS' = '22_04-lts'
                'UB2204-LTS-G2' = '22_04-lts-gen2'
            }

            if ($skuAliases.ContainsKey($upper)) {
                $desired = $skuAliases[$upper]
                $candidate = $catalog | Where-Object { $_.imageSourceData -and $_.imageSourceData.sku -ieq $desired } | Select-Object -First 1
                if ($candidate) {
                    $Sku = $candidate.imageSourceData.sku
                    $match = $candidate
                    Write-Verbose "Alias '$upper' mapped to catalog SKU '$Sku'"
                }
            }

            # Windows 11 shorthand handling: choose AVD (multi-session) vs Ent (single-session)
            if (-not $match) {
                if ($upper -in @('W11-23H2','W11-24H2','W11-25H2')) {
                    $pattern = switch ($upper) { 'W11-23H2' { '23h2' } 'W11-24H2' { '24h2' } 'W11-25H2' { '25h2' } default { '' } }
                    if ($pattern -ne '') {
                        # Prefer AVD if multi-session, otherwise prefer ENT
                        $candidates = $catalog | Where-Object { $_.imageSourceData -and $_.imageSourceData.sku -match ("win11.*${pattern}") }
                        if ($candidates) {
                            if ($IsMultiSession) {
                                $candidate = $candidates | Where-Object { $_.imageSourceData.sku -match 'avd$' } | Select-Object -First 1
                            }
                            else {
                                $candidate = $candidates | Where-Object { $_.imageSourceData.sku -match 'ent$' } | Select-Object -First 1
                            }
                            if (-not $candidate) { $candidate = $candidates | Select-Object -First 1 }
                            if ($candidate) {
                                $Sku = $candidate.imageSourceData.sku
                                $match = $candidate
                                Write-Verbose "Shorthand SKU '$upper' mapped to catalog SKU '$Sku' (IsMultiSession=$IsMultiSession)"
                            }
                        }
                    }
                }
            }
        }

        if (-not $match) {
            throw "New-HCSImage: Sku '$Sku' not found in provider catalog for ProviderInstanceId $ProviderInstanceId"
        }
        else {
            # If the matched catalog entry provides a canonical SKU, update the requested
            # `$Sku` so the resolved output reflects the catalog's canonical identifier.
            if ($match.imageSourceData -and $match.imageSourceData.sku) {
                if ($Sku -ne $match.imageSourceData.sku) {
                    Write-Verbose "Canonicalizing requested Sku '$Sku' -> '$($match.imageSourceData.sku)'"
                    $Sku = $match.imageSourceData.sku
                }
            }

            Write-Verbose "Catalog match found for SKU '$Sku' — canonicalizing and populating metadata."

            # Helper to safely get fields from match.imageSourceData or fall back to top-level match
            if ($match.imageSourceData) {
                $md = $match.imageSourceData
            }
            else {
                $md = @{}
                foreach ($k in @('publisher','offer','version','osType','isMultiSessionOS','hyperVGeneration','sku')) {
                    if ($match.PSObject.Properties.Name -contains $k) { $md[$k] = $match.$k }
                }
            }

            # Publisher
            if ($md.publisher) {
                if ($PSBoundParameters.ContainsKey('Publisher')) {
                    if ($Publisher -ne $md.publisher) { Write-Verbose "Overriding provided Publisher with catalog value: $($md.publisher)"; $Publisher = $md.publisher }
                }
                else { $Publisher = $md.publisher }
            }

            # Offer
            if ($md.offer) {
                if ($PSBoundParameters.ContainsKey('Offer')) {
                    if ($Offer -ne $md.offer) { Write-Verbose "Overriding provided Offer with catalog value: $($md.offer)"; $Offer = $md.offer }
                }
                else { $Offer = $md.offer }
            }

            # Version
            if ($md.version) {
                if ($PSBoundParameters.ContainsKey('Version')) {
                    if ($Version -ne $md.version) { Write-Verbose "Overriding provided Version with catalog value: $($md.version)"; $Version = $md.version }
                }
                else { $Version = $md.version }
            }

            # OsType
            if ($md.osType) {
                $canonOs = $md.osType.ToUpper()
                if ($PSBoundParameters.ContainsKey('OsType')) {
                    if ($OsType.ToUpper() -ne $canonOs) { Write-Verbose "Overriding provided OsType with catalog value: $canonOs"; $OsType = $canonOs }
                }
                else { $OsType = $canonOs }
            }

            # IsMultiSession: only override if user explicitly provided -IsMultiSession
            if ($md.isMultiSessionOS -ne $null) {
                $canonMulti = [bool]$md.isMultiSessionOS
                if ($PSBoundParameters.ContainsKey('IsMultiSession')) {
                    if ([bool]$IsMultiSession -ne $canonMulti) { Write-Verbose "Overriding provided IsMultiSession with catalog value: $canonMulti"; $IsMultiSession = $canonMulti }
                }
                else {
                    Write-Verbose "Catalog provides IsMultiSession=$canonMulti but parameter not supplied; keeping default IsMultiSession=$IsMultiSession"
                }
            }

            # GenerationType (hyperVGeneration)
            if ($md.hyperVGeneration) {
                if ($PSBoundParameters.ContainsKey('GenerationType')) {
                    if ($GenerationType -ne $md.hyperVGeneration) { Write-Verbose "Overriding provided GenerationType with catalog value: $($md.hyperVGeneration)"; $GenerationType = $md.hyperVGeneration }
                }
                else { $GenerationType = $md.hyperVGeneration }
            }

            # OsDisplayName
            if ($match.displayName) {
                if ($PSBoundParameters.ContainsKey('OsDisplayName')) {
                    if ($OsDisplayName -ne $match.displayName) { Write-Verbose "Overriding provided OsDisplayName with catalog value: $($match.displayName)"; $OsDisplayName = $match.displayName }
                }
                else { $OsDisplayName = $match.displayName }
            }

            # If user didn't provide VNetId/SubnetId, try to pick a preferred subnet
            try {
                if (-not $VNetId -or -not $SubnetId) {
                    Write-Verbose "Auto-selecting preferred VNet/Subnet for provider $ProviderInstanceId"
                    $netResp = Get-HCSNetworks -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId -Preffered $true
                    if ($netResp) {
                        $netList = @()
                        if ($netResp.PSObject.Properties.Name -contains 'desktop') { $netList = $netResp.desktop }
                        elseif ($netResp.PSObject.Properties.Name -contains 'content') { $netList = $netResp.content }
                        elseif ($netResp -is [System.Array]) { $netList = $netResp }
                        else { $netList = @($netResp) }

                        $firstSubnet = $netList | Where-Object { ($_.kind -and ($_.kind -match 'subnet' -or $_.kind -match 'subnets')) -or ($_.data -and $_.data.name) } | Select-Object -First 1
                        if ($firstSubnet) {
                            if (-not $SubnetId) {
                                if ($firstSubnet.id) { $SubnetId = $firstSubnet.id }
                                elseif ($firstSubnet.data -and $firstSubnet.data.parent -and $firstSubnet.data.name) { $SubnetId = "$($firstSubnet.data.parent)/subnets/$($firstSubnet.data.name)" }
                            }
                            if (-not $VNetId) {
                                if ($firstSubnet.data -and $firstSubnet.data.parent) { $VNetId = $firstSubnet.data.parent }
                                elseif ($SubnetId) { $VNetId = ($SubnetId -replace '/subnets/.*$','') }
                            }
                            Write-Verbose "Auto-selected VNetId='$VNetId', SubnetId='$SubnetId'"
                        }
                        else {
                            Write-Verbose "No preferred subnets found for provider $ProviderInstanceId"
                        }
                    }
                }

                if ($VNetId) {
                    Write-Verbose "Validating VNet '$VNetId' against preferred networks for provider $ProviderInstanceId"
                    $netResp = Get-HCSNetworks -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId -Preffered $true
                    if (-not $netResp) { throw "New-HCSImage: No networks returned for provider $ProviderInstanceId" }
                    $netList = @()
                    if ($netResp.PSObject.Properties.Name -contains 'desktop') { $netList = $netResp.desktop }
                    elseif ($netResp.PSObject.Properties.Name -contains 'content') { $netList = $netResp.content }
                    elseif ($netResp -is [System.Array]) { $netList = $netResp }
                    else { $netList = @($netResp) }

                    $foundVnet = $netList | Where-Object {
                        ($_.id -and (
                            ($_.id -ieq $VNetId) -or
                            ($_.id -like "$VNetId*") -or
                            ($VNetId -like ($_.id + '*'))
                        )) -or
                        ($_.vnetId -and ($_.vnetId -ieq $VNetId)) -or
                        ($_.networkId -and ($_.networkId -ieq $VNetId)) -or
                        ($_.resourceId -and ($_.resourceId -ieq $VNetId))
                    } | Select-Object -First 1

                    if (-not $foundVnet) { throw "New-HCSImage: VNet '$VNetId' not found among preferred networks for provider $ProviderInstanceId" }
                }

                if ($SubnetId) {
                    Write-Verbose "Validating Subnet '$SubnetId' under VNet '$VNetId' for provider $ProviderInstanceId"
                    $subnets = Get-HCSSubnets -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId -VnetId $VNetId
                    if (-not $subnets) { throw "New-HCSImage: No subnets found for VNet '$VNetId' (Provider $ProviderInstanceId)" }
                    $foundSubnet = $subnets | Where-Object {
                        ($_.id -and (
                            ($_.id -ieq $SubnetId) -or
                            ($_.id -like "*$SubnetId") -or
                            ($_.id -like "$VNetId*" -and $_.id -like "*${SubnetId.Split('/')[-1]}")
                        )) -or
                        ($_.subnetId -and ($_.subnetId -ieq $SubnetId)) -or
                        ($_.resourceId -and ($_.resourceId -ieq $SubnetId)) -or
                        ($_.name -and ($_.name -ieq $SubnetId))
                    } | Select-Object -First 1
                    if (-not $foundSubnet) { throw "New-HCSImage: Subnet '$SubnetId' not found under VNet '$VNetId' for provider $ProviderInstanceId" }
                }

                if ($VmSize) {
                    Write-Verbose "Validating VmSize '$VmSize' via Get-HCSAzureVmSkus"
                    $vmSku = Get-HCSAzureVmSkus -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId -VmSize $VmSize
                    if (-not $vmSku) { throw "New-HCSImage: VmSize '$VmSize' not found for provider instance '$ProviderInstanceId' and org '$OrgId'" }
                }
            }
            catch {
                throw "New-HCSImage: Validation failed - $($_.Exception.Message)"
            }
        }
        if ($ResolveOnly) {
            $resolved = [PSCustomObject]@{
                Sku               = $Sku
                Publisher         = $Publisher
                Offer             = $Offer
                Version           = $Version
                IsMultiSession    = $IsMultiSession
                OsType            = $OsType
                GenerationType    = $GenerationType
                OsDisplayName     = $OsDisplayName
                ProviderInstanceId= $ProviderInstanceId
                SourceStreamType  = $sourceStreamType
            }
            Write-Output $resolved
            return
        }
        $bodyObj = @{
            assetDetails = @{
                data = @{
                    generationType  = $GenerationType
                    licenseType     = $LicenseType
                    offer           = $Offer
                    publisher       = $Publisher
                    sku             = $Sku
                    subNet          = $SubnetId
                    version         = $Version
                    vNet            = $VNetId
                    vmSize          = $(
                        if ($vmSku) {
                            if ($vmSku.id) { $vmSku.id }
                            elseif ($vmSku.data -and $vmSku.data.name) { $vmSku.data.name }
                            else { $VmSize }
                        }
                        else { $VmSize }
                    )
                    securityProfile = @{
                        securityType = $SecurityType
                        uefiSettings = @{
                            secureBootEnabled = [bool]$SecureBootEnabled
                            vTpmEnabled       = [bool]$VTpmEnabled
                        }
                    }
                }
                vmInfo = @{
                    username = $AdminUsername
                    password = @($pwdCharArray)   # API expects char array
                }
                options = @{
                    createPublicIp = [bool]$CreatePublicIp
                    openSSHPort    = [bool]$OpenSSHPort
                }
                type = $assetType
            }
            gpuType            = $GpuType
            os                 = $OsDisplayName
            osType             = $OsType
            providerInstanceId = $ProviderInstanceId
            providerLabel      = $ProviderLabel
            sourceStreamType   = $sourceStreamType
            streamDescription   = $ImageDescription
            streamName          = $ImageName
            markers            = @($Markers | ForEach-Object { @{ name = $_ } })
            versionSource      = $VersionSource
            versionType        = $VersionType
            isMultiSession     = "$IsMultiSession".ToLower()
            orgId              = $OrgId
        }

        $json = $bodyObj | ConvertTo-Json -Depth 8
        write-verbose "Constructed request body: $json"

        if ($PSCmdlet.ShouldProcess($ImageName, "Submit HCS image import request ($ImageSource)")) {
            try {
                write-verbose "Submitting import request to $ImportUri with headers $($Headers | ConvertTo-Json) and body $json"
                $response = Invoke-RestMethod -Method Post -Uri $ImportUri -Headers $Headers -Body $json
                write-verbose "Import request successful. Response: $($response | ConvertTo-Json -Depth 5)"
                return $response
                #write-host -ForegroundColor Green "Import request for image '$ImageName' submitted successfully. Monitor the Horizon console for progress and completion."
            }
            catch {
                if ($_.Exception.Response -and $_.Exception.Response.GetResponseStream) {
                    $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                    $errBody = $reader.ReadToEnd()
                    try {
                        $errObj = $errBody | ConvertFrom-Json -ErrorAction Stop
                        $status = if ($errObj.status) { $errObj.status } else { ($_.Exception.Response.StatusCode | ForEach-Object { $_.ToString() }) }
                        $lines = @()
                        if ($errObj.errors) {
                            foreach ($e in $errObj.errors) {
                                $code = if ($e.code) { $e.code } else { '' }
                                $msg  = if ($e.message) { $e.message } else { '' }
                                $detail = if ($e.detail) { $e.detail } else { '' }
                                $lines += ("{0}{1}{2}" -f ($code -ne '' ? "[$code] " : ''), $msg, ($detail -ne '' ? " - $detail" : ''))
                            }
                        }
                        elseif ($errObj.message -or $errObj.detail) {
                            $lines += ("{0}{1}" -f ($errObj.message -ne $null ? $errObj.message : ''), ($errObj.detail -ne $null ? " - $($errObj.detail)" : ''))
                        }
                        $summary = if ($lines.Count -gt 0) { $lines -join "`n" } else { $errBody }
                        throw "Import request failed: $($_.Exception.Message)`nStatus: $status`nResponse details:`n$summary"
                    }
                    catch {
                        throw "Import request failed: $($_.Exception.Message)`nResponse: $errBody"
                    }
                }
                else {
                    throw "Import request failed: $($_.Exception.Message)"
                }
            }
        }
    }
}

function Get-HCSImageResources {
        <#
        .SYNOPSIS
            Retrieves image source resources from the imagemgmt service
        .DESCRIPTION
            The Get-HCSImageResources cmdlet queries the imagemgmt API for image source
            entries. Query string parameters supported are `provider_type`, `source_stream`,
            and `provider_instance_id`. Pagination can be controlled with `-Page` and `-Size`.
        .PARAMETER OrgId
            Optional org id. If not provided the token context will be used where possible.
        .PARAMETER ProviderType
            Provider type for the image source (for example: AZURE).
        .PARAMETER SourceStream
            Source stream for the image source (for example: AZURE_MARKET_PLACE).
        .PARAMETER ProviderInstanceId
            Provider instance id to filter image sources.
        .PARAMETER Page
            Page number (default 0).
        .PARAMETER Size
            Page size (default 200).
        .PARAMETER Sort
            Sort order (default 'asc').
        .EXAMPLE
            Get-HCSImageResources -ProviderType AZURE -SourceStream AZURE_MARKET_PLACE -ProviderInstanceId 66eacc4e2e61330d52254409
        .EXAMPLE
            Get-HCSImageResources -ProviderType AZURE -SourceStream AZURE_MARKET_PLACE -ProviderInstanceId 66eacc4e2e61330d52254409 -Page 0 -Size 200 -Sort asc
        .EXAMPLE
            Get-HCSImageResources -ProviderInstanceId 123456789012
        #>
        [CmdletBinding(DefaultParameterSetName = 'OrgId')]
        Param(
            [ValidateNotNullOrEmpty()]
            [Parameter(Mandatory = $false)]
            [String]$OrgId,

            [ValidateNotNullOrEmpty()]
            [Parameter(Mandatory = $false)]
            [ValidateSet('AKKA','ALIYUN','AWS','AZURE','GCP','NUTANIX','VIEW','VSPHERE','WINDOWS_365','ZEROCLOUD', IgnoreCase=$true)]
            [String]$ProviderType = 'AZURE',

            [ValidateNotNullOrEmpty()]
            [Parameter(Mandatory = $false)]
            [ValidateSet(
                'IMPORTED_VMS','AZURE_MARKET_PLACE','AKKA_MARKET_PLACE','VSPHERE_CATALOG','NUTANIX_IMAGES','AZURE_SIG','AKKA_SIG','AZURE_CUSTOM_VM','AKKA_CUSTOM_VM','UPLOADED','AWS_AMIS','AWS_WORKSPACE_BUNDLES','AWS_WORKSPACE_IMAGES','AWS_EC2_INSTANCE','GCP_IMAGES','VIEW_IMAGES','AKKA_IMAGES','COPIED_FROM_VERSION','COPIED_FROM_AZURE_VERSION','COPIED_FROM_VIEW_IMAGE_VERSION','COPIED_FROM_AWS_IMAGE_VERSION',
                IgnoreCase=$true
            )]
            [String]$SourceStream = 'AZURE_MARKET_PLACE',

            [ValidateNotNullOrEmpty()]
            [Parameter(Mandatory = $true)]
            [String]$ProviderInstanceId,

            [ValidateNotNullOrEmpty()]
            [Parameter(Mandatory = $false)]
            [ValidateSet('WINDOWS','LINUX','ALL', IgnoreCase=$true)]
            [String]$OsType = 'ALL',

            [Parameter(Mandatory = $false)]
            [Int]$Page = 0,

            [Parameter(Mandatory = $false)]
            [Int]$Size = 200,

            [Parameter(Mandatory = $false)]
            [String]$Sort = 'asc'
        )

        $headers = @{ 'Authorization' = "Bearer $env:HCSAccessToken"; 'Accept' = "application/json" }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        Write-Verbose "Token is valid"

        # If OrgId not provided, try to extract from token context_name
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) {
                Write-Verbose "Using orgId from token context: $tokenOrg"
                $OrgId = $tokenOrg
                Write-Verbose "OrgId set to: $OrgId"
            }
        }

        $baseUrl = "https://cloud-sg.horizon.omnissa.com/imagemgmt/v1/image-sources"
        write-verbose "Base URL: $baseUrl"

        # Normalize casing (API expects uppercase values)
        if ($ProviderType) { $ProviderType = $ProviderType.ToUpper() }
        if ($SourceStream) { $SourceStream = $SourceStream.ToUpper() }
        if ($ProviderInstanceId) { $ProviderInstanceId = $ProviderInstanceId }
        if ($OsType) { $OsType = $OsType.ToUpper() }

        # Build query string parameters
        $qs = @()
        if ($ProviderType) { $qs += "provider_type=$ProviderType" }
        if ($SourceStream) { $qs += "source_stream=$SourceStream" }
        if ($ProviderInstanceId) { $qs += "provider_instance_id=$ProviderInstanceId" }
        if ($OsType -and $OsType -ne 'ALL') { $qs += "os_type=$OsType" }
        if ($Page -ne $null) { $qs += "page=$Page" }
        if ($Size -ne $null) { $qs += "size=$Size" }
        if ($Sort) { $qs += "sort=$Sort" }

        $query = $qs -join '&'
        $url = if ($query) { "$baseUrl"+"?$query" } else { $baseUrl }

        Write-Verbose "Image resources API URL: $url"

        try {
            $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
            write-verbose "API response - $($response | ConvertTo-Json -Depth 5)"
            if ($response.PSObject.Properties.Name -contains 'content') {
                return $response.content
            }
            else {
                return $response
            }
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSImageResources: Unable to retrieve image resources"
            Write-Host $_.Exception.Message
        }
}

# --- Pool related functions ---

function Get-HCSPool {
    <#
    .SYNOPSIS
        Gets the Horizon next-gen Pool details.
    .DESCRIPTION
        Retrieves information about the pools created in the next-gen system with configured properties.
        It can fetch all pools or specific pool details based on PoolId .
    .PARAMETER OrgId
        Organization ID (long OrgId).
    .PARAMETER PoolId
        Pool ID for a specific pool.
    .Switch Summary
        If specified, returns a summary of the pool details instead of full details.
    .Switch ExportFriendly
        When used with -Summary, returns objects suitable for CSV export instead of formatted table output.
    .EXAMPLE
        Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000
    .EXAMPLE
        Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 66a2334g33xxxx
    .EXAMPLE
        # Get Summary of All Pools in a Table format

            Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary
            
        # Export Summary to CSV

            Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "pools-summary.csv" -NoTypeInformation

        # Get limited / basic details of All Pools

            Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 | select id,name,vmNamePattern,templateType

        # Get Pool subnets & available Ip's

            Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,templateType,@{N="Subnet";E={$_.networks.data.name}},@{N="Available IPs";E={$_.networks.data.availableIpAddresses}}|ft

        #  The Get-HCSPool function now supports CSV-friendly output when using the -Summary switch.
            Use the -ExportFriendly parameter with -Summary to get objects suitable for CSV export.
    
            Example:
            Get-HCSPool -OrgId "your-org-id" -Summary -ExportFriendly | Export-Csv -Path "pools-summary.csv" -NoTypeInformation

    #>
    
    [CmdletBinding(DefaultParameterSetName = 'OrgId')]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$PoolId,

        [Parameter(Mandatory = $false)]
        [switch]$Summary,

        [Parameter(Mandatory = $false)]
        [switch]$ExportFriendly
    )
    
    # Parameter validation
    if ($ExportFriendly -and -not $Summary) {
        Write-Host -ForegroundColor Red "The -ExportFriendly parameter can only be used with -Summary"
        return
    }
    
    # Authorization header
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }
    
    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Construct base URL
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates"

    # Add query parameters based on input
    $queryParams = @{
        size   = 1000
        sort   = 'asc'
        org_id = $OrgId
    }

    if ($PoolId) {
        # Use alternate URL for specific pool queries
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates"
        $uri = "$baseUrl/$PoolId`?status=true&expanded=true"
        Write-Verbose " URL - $uri "
    }
    else {
        # Construct the URL with query parameters
        $uri = "$baseUrl" + "?" + (($queryParams.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "&")
        Write-Verbose " URL - $uri "
    }


    try {
        $response = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers -ErrorAction Stop
        write-verbose $response
        #check if response has the content key
        if ($response.PSObject.Properties.Name -contains "content") {
            $pools = $response.content
            # data variable is for just see the data in versbose - since the output is System.Object[] formatting the output
            $poolData = $pools | Format-List | Out-String
            write-verbose $poolData
        }
        else {
            $pools = $response
        }
        if ($Summary) {
            $info = @(foreach ($pool in $pools) {
                    # Create a custom object for each pool with selected properties
                    [PSCustomObject]@{
                        PoolId = $pool.id
                        OrgId  = $OrgId
                        Name   = $pool.name
                        Status = if ($pool.PSObject.Properties.Name -contains 'reportedStatus' -and $null -ne $pool.reportedStatus) { $pool.reportedStatus.status } else { $null }
                        Type   = $pool.templateType
                        EdgeDeploymentId = $pool.edgeDeploymentId
                        Limit  = if ($pool.PSObject.Properties.Name -contains 'sparePolicy' -and $null -ne $pool.sparePolicy) { $pool.sparePolicy.limit } else { $null }
                        Min    = if ($pool.PSObject.Properties.Name -contains 'sparePolicy' -and $null -ne $pool.sparePolicy) { $pool.sparePolicy.Min } else { $null }
                        Max    = if ($pool.PSObject.Properties.Name -contains 'sparePolicy' -and $null -ne $pool.sparePolicy) { $pool.sparePolicy.Max } else { $null }
                        Provisioned   = if ($pool.PSObject.Properties.Name -contains 'reportedStatus' -and $null -ne $pool.reportedStatus) { $pool.reportedStatus.provisionedVMs } else { $null }
                        Used   = if ($pool.PSObject.Properties.Name -contains 'reportedStatus' -and $null -ne $pool.reportedStatus) { $pool.reportedStatus.consumedVMs } else { $null }
                        Creating    = if ($pool.PSObject.Properties.Name -contains 'reportedStatus' -and $null -ne $pool.reportedStatus) { $pool.reportedStatus.provisioningVMs } else { $null }
                        Deleting    = if ($pool.PSObject.Properties.Name -contains 'reportedStatus' -and $null -ne $pool.reportedStatus) { $pool.reportedStatus.deletingVMs } else { $null }
                        Error    = if ($pool.PSObject.Properties.Name -contains 'reportedStatus' -and $null -ne $pool.reportedStatus) { $pool.reportedStatus.errorVMs } else { $null }
                        Maintenance  = if ($pool.PSObject.Properties.Name -contains 'reportedStatus' -and $null -ne $pool.reportedStatus) { $pool.reportedStatus.maintenanceVMs } else { $null }
                        
                    }
                })
            #$info

            # Get column names
            $columns = $info[0].PSObject.Properties.Name
            write-verbose "Columns: $columns"

            # Detect numeric columns
            $nuColumns = $columns | Where-Object {
                    ($info | Select-Object -ExpandProperty $_ | Where-Object { $_ -ne $null }) -is [int] -or
                    ($info | Select-Object -ExpandProperty $_ | Where-Object { $_ -ne $null }) -is [double]
            }
            write-verbose "numericColumns: $nuColumns"

             $numericColumns = @(
                'Provisioned','Used','Creating','Deleting','Error','Maintenance'
            )

            # Create separator row with '---'
            $separatorRow = [PSCustomObject]@{}
            foreach ($col in $columns) {
                $separatorRow | Add-Member -NotePropertyName $col -NotePropertyValue '---'
            }

            # Create total row with summed numeric columns
            $totalRow = [PSCustomObject]@{}
            foreach ($col in $columns) {
                if ($col -eq 'PoolId') {
                    $totalRow | Add-Member -NotePropertyName $col -NotePropertyValue 'Total'
                }
                elseif ($numericColumns -contains $col) {
                    $sum = [int]($info | Measure-Object -Property $col -Sum).Sum
                    $totalRow | Add-Member -NotePropertyName $col -NotePropertyValue $sum
                }
                else {
                    $totalRow | Add-Member -NotePropertyName $col -NotePropertyValue ''
                }
            }

            # Return data based on output preference
            if ($ExportFriendly) {
                # Return objects suitable for CSV export (includes totals row)
                return ($info + $totalRow)
            } else {
                # Return formatted table for console display
                ($info + $separatorRow + $totalRow)|Format-Table * 
            }
        }
        else {
            # Return full pool details with OrgId added
            $poolsWithOrgId = @()
            foreach ($pool in $pools) {
                $pool | Add-Member -NotePropertyName 'OrgId' -NotePropertyValue $OrgId -Force
                $poolsWithOrgId += $pool
            }
            return $poolsWithOrgId
        }
        
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSPool: Unable to retrieve Pool details"
        Write-Host ($_ | Out-String)
        return
    }
}

function New-HCSPool {
    <#  
        .SYNOPSIS  
            Creates a New Pool with provided parameters in next-gen Org  
        .DESCRIPTION  
            Creates a New Pool with provided parameters in next-gen Org    
            If a JSON payload exists, there is no need to pass any parameters, as the cmdlet will read the information from the JSON file and create the pool accordingly.
            However, if the JSON parameters are not provided, you must pass the following mandatory parameters:
                OrgId,PoolName,PoolType,ImageId,MarkerId,VmModelSku,DiskSku,ActiveDirectoryId,uagDeploymentId,providerId,DesktopAdminUsername,DesktopAdminPassword,ComputerOU
            
            The cmdlet automatically validates that the specified image supports the pool type being created.
            MULTI_SESSION pools require images with multi-session OS support. If a MULTI_SESSION pool is requested with a single-session image, creation will be rejected.
        .PARAMETER OrgId  
            The long OrgId for the organization. Please copy and input the OrgId into this parameter.  
        .PARAMETER PoolName
            Name of the pool.
        .PARAMETER PoolType
            Provide the poolType - allowed values are 'FLOATING', 'DEDICATED', 'MULTI_SESSION'
        .PARAMETER ProvisioningType
            Provide the ProvisioningType - allowed values are 'ON_DEMAND', 'UP_FRONT'
        .PARAMETER Description
            It's an optional parameter . provide a description for the pool if necessary 
        .PARAMETER ImageId
            provide the mageId from which pool VMs needs to be created . Get-HCSImage will help 
        .PARAMETER MarkerId
            provide the MarkerId of the ImageId from which pool VMs needs to be created . Get-HCSImage will help 
        .PARAMETER AvailabilityZone
            The Boolean value defaults to $false. Set it to $true to enable the AvailabilityZone.
        .PARAMETER VmModelSku
            Provide the VmModel - Ex: Standard_A4_v2
        .PARAMETER DiskSku
            Provide the DiskSku - allowed values are 'Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'Standard_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'UltraSSD_LRS'
        .PARAMETER ComputerOU
            Provide the computerOU where the VM's will join the domain - Ex: "OU=Computers,OU=Horizon,DC=domain,DC=com"
        .PARAMETER SubnetId
            Provide the SubnetId Ex: "/subscriptions/xxx-34a2-4a23-x9f7-254xxxfb3/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_CENTRAL_VNET_01/subnets/VDI01"
            (Get-HCSNetworks -OrgId $OrgId -ProviderId $ProviderId -Environment Azure -Preffered $true).desktop can help in getting the information
            if the SubnetId not provided then cmdlet take the preffered networks on the provider as input
        .PARAMETER providerId
            Provide the providerID 
        .PARAMETER ActiveDirectoryId
            Provide the ActiveDirectoryId
            Get-HCSAD cmdlet will be useful to get this information
        .PARAMETER uagDeploymentId
            Provide the UagDeploymentId
            Get-HCSUAG cmdlet will be useful to get this information
        .PARAMETER VmNamePrefix
            Provide the VMNamePattern , if not provided then from the poolName the cmdlet autogenerates
        .PARAMETER ReuseVmId
            The Boolean value defaults to $true. Set it to $false if new vmName needed
        .PARAMETER DesktopAdminUsername
            Image Vm administrator user name
        .PARAMETER DesktopAdminPassword
            Image Vm administrator password
            since the parameter is a securestring - convert the password to securestring and pass as a variable
            Example:
                $password="P@s$W0rd123#" | ConvertTo-SecureString -AsPlainText -Force
            
                To check the above converted password is correct then execute -> ConvertFrom-SecureString $password -AsPlainText
        .PARAMETER DiskEncryption
            The Boolean value defaults to $false. Set it to $true to enable the DiskEncryption.
        .PARAMETER MinSpareVm
            Minimum number of spare/unassigned VM's to be always available in a pool
            Default value is set to 1 and can be modified after pool creation
        .PARAMETER MaximumSpareVm
            Maximum number of spare/unassigned VM's can be possible in a pool
            Default value is set to 1 and can be modified after pool creation
        .PARAMETER MaximumVm
            Maximum number of VM's can be provisioned in the pool
            Default value is set to 1 and can be modified after pool creation
        .PARAMETER SessionsPerVm
            Default to 1 and configurable 
            How many sessions can be possible in a VM , For Muiltisession Pools this parameter can be configurable and if not provided for any reason this input is editable from the pool
            For Dedicated & Floating pools this values shoubde set to 1
        .PARAMETER ProxyServer
            proxy server IP / Hostname for agent to Horizon Cloud ControlPlane communication
        .PARAMETER ProxyPort
            proxy servver port
        .PARAMETER DEMId
            if DEM is configured , provide the DEM ID
            if the DEM ID is passwed ,DEM uses NOAD mode hence if DEM is delivered through group polices then don't specify this parameter
        .PARAMETER Hibernation
            Boolean parameter to enable hibernation for DEDICATED pools. Default is $false.
            When set to $true, enables VM hibernation capability for eligible VM sizes.
        .PARAMETER TimeZone
            TimeZone for the template. Default is 'Asia/Kolkata'.
            Example: 'America/New_York', 'Europe/London', etc.
        .PARAMETER DayLightDisabled
            Boolean to disable daylight saving time. Default is $false.
        .PARAMETER PostCustomizationScriptPath
            Path to a custom post-customization script to run after VM provisioning.
        .PARAMETER PostCustomizationScriptParam
            Parameters to pass to the post-customization script.
        .PARAMETER PostCustomizationScriptExecutionTimeSecs
            Timeout in seconds for the post-customization script execution.
        .PARAMETER PostCustomizationFailOnStartupError
            Boolean to fail startup if post-customization script fails. Default is $false.
        .PARAMETER AzureHybridJoinEnabled
            Boolean to enable Azure Hybrid Join. Default is $false.
            Set to $true to join VMs to Azure AD seamlessly.
        .PARAMETER JsonFilePath
            Provide the path to JSON file
        .EXAMPLE
            # Pool creation by providing JSON file

                New-HCSPool -JsonFilePath "C:\temp\new-pool-01.json" -Verbose

            # Pool Creation with Mandatory parameters

                New-HCSPool -PoolName "P01-Shell-Pool" -PoolType FLOATING -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_F2s -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -Verbose

            # Pool Creation with proxy

                New-HCSPool -PoolName "P02-Shell-Pool" -PoolType FLOATING -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_F2s -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -ProxyServer "10.0.0.4" -ProxyPort 3128 -Verbose

            # Pool creation with provision type as OnDemand , SpareVMs,specific Subnet & sessionperVM for a MultiSession Pool

                New-HCSPool -PoolName "P03-Shell-Pool" -PoolType FLOATING -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_F2s -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -SubnetId "/subscriptions/xxxxe-2xx2-xxx-8xxx-xx61xxxxf4/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_W2_VNET_01/subnets/VM_02" -ProvisioningType ON_DEMAND -MinSpareVm 2 -MaximumSpareVm 3 -MaximumVm 10 -SessionsPerVm 7 -Verbose

            # Pool creation for DEDICATED pool with hibernation enabled

                New-HCSPool -PoolName "P04-Dedicated-Hibernation" -PoolType DEDICATED -ImageId 660axxdf3dxxxd06cxxc -MarkerId 660ab3xxxx0882xx02 -OrgId "f9b98412-658b-45db-a06b-000000000000" -VmModelSku Standard_D2as_v5 -DiskSku StandardSSD_LRS -ComputerOU "OU=Computers,OU=Horizon,DC=domain,DC=com" -ActiveDirectoryId 6451f755xxxx72dd5xxx52 -uagDeploymentId 64ae68xxxx09a38xx1 -ProviderInstanceId 6450e94xxxfxxcxxxd3dx -DesktopAdminUsername "localadmin" -DesktopAdminPassword $password -Hibernation $true -TimeZone "America/New_York" -AzureHybridJoinEnabled $true -Verbose
            
        .NOTES
            Image Validation:
            The cmdlet automatically validates image compatibility with the specified PoolType:
            - MULTI_SESSION pools require images with supportsMultiSession = $true
            - DEDICATED and FLOATING pools support all image types
            If image validation fails, pool creation will be rejected with a detailed error message.
            
            If image details cannot be retrieved, creation will proceed with a warning to allow fallback scenarios.
    #>
    [CmdletBinding()]
    param(

        [Parameter(Mandatory = $false, Position = 0, ParameterSetName = 'JsonInput')]
        [ValidateNotNullOrEmpty()]
        [String]$JsonFilePath,

        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [Parameter(Mandatory = $false)]
        [string]$PoolName,

        [Parameter(Mandatory = $false)]
        [ValidateSet('FLOATING', 'DEDICATED', 'MULTI_SESSION')]
        [string]$PoolType,

        [string]$Description,
        [Parameter(Mandatory = $false)]
        [string]$ImageId,

        [Parameter(Mandatory = $false)]
        [string]$MarkerId,

        [bool]$AvailabilityZone = $false,

        [Parameter(Mandatory = $false)]
        [ValidatePattern("^Standard_[A-Za-z0-9]+$")]
        [string]$VmModelSku,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'Standard_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'UltraSSD_LRS')]
        [string]$DiskSku,

        [string]$SubnetId,
        [string]$ComputerOU,

        [Parameter(Mandatory = $false)]
        [string]$ActiveDirectoryId,

        [Parameter(Mandatory = $false)]
        [string]$uagDeploymentId,

        [Parameter(Mandatory = $false)]
        [Alias('ProviderId')]
        [string]$ProviderInstanceId,

        [ValidateSet('ON_DEMAND', 'UP_FRONT')]
        [string]$ProvisioningType = "UP_FRONT",

        [int]$MinSpareVm = 1,
        [int]$MaximumSpareVm = 1,
        [int]$MaximumVm = 1,
        [int]$SessionsPerVm = 5,
        [string]$VmNamePrefix,
        [int]$DiskSizeInGB = 127,

        [Boolean]$ReuseVmId = $true,

        [Parameter(Mandatory = $false)]
        [string]$DesktopAdminUsername,

        [Parameter(Mandatory = $false)]
        [SecureString]$DesktopAdminPassword,

        [bool]$DiskEncryption = $false,
        [string]$DEMId,

        [ValidateNotNullOrEmpty()]
        [string]$ProxyServer,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [int]$ProxyPort,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [bool]$ManualVM = $false,

        [Parameter(Mandatory = $false)]
        [bool]$Hibernation = $false,

        [Parameter(Mandatory = $false)]
        [string]$TimeZone = "US/Eastern",

        [Parameter(Mandatory = $false)]
        [bool]$DayLightDisabled = $true,

        [Parameter(Mandatory = $false)]
        [string]$PostCustomizationScriptPath,

        [Parameter(Mandatory = $false)]
        [string]$PostCustomizationScriptParam,

        [Parameter(Mandatory = $false)]
        [int]$PostCustomizationScriptExecutionTimeSecs,

        [Parameter(Mandatory = $false)]
        [bool]$PostCustomizationFailOnStartupError = $false,

        [Parameter(Mandatory = $false)]
        [bool]$AzureHybridJoinEnabled = $false
    )

    Process {
        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"; 
            'content-type'  = "application/json"; 
            'Accept'        = "application/json";
        }

        # Check token validity
        $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        if ((Get-Date).AddMinutes(5) -lt $tokenexpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }
        Write-Verbose "Token is valid"

        # If OrgId not provided, try to extract from token context_name
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) {
                Write-Verbose "Using orgId from token context: $tokenOrg"
                $OrgId = $tokenOrg
                Write-Verbose "OrgId set to: $OrgId"
            }
        }
        elseif ($OrgId) {
            Write-Verbose "Using provided OrgId: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }


        
        try {
            if ($JsonFilePath) {
                # Check if the JSON file exists
                if (-not (Test-Path -Path $JsonFilePath)) {
                    Throw "The specified JSON file '$JsonFilePath' does not exist."
                }
                # Read and parse the JSON file
                $jsonPayload = Get-Content -Path $JsonFilePath -Raw | ConvertFrom-Json
                # Convert the JSON object back to a string for the payload
                $payloadJson = $jsonPayload | ConvertTo-Json -Depth 10
                Write-Verbose "JsonInput provided is - $payloadJson"
            }
            else {
                # Check if Mandatory parameters are provided
                if (-not ($PSBoundParameters.ContainsKey('OrgId') -and $PSBoundParameters.ContainsKey('PoolName') -and $PSBoundParameters.ContainsKey('PoolType') -and $PSBoundParameters.ContainsKey('ImageId') -and $PSBoundParameters.ContainsKey('MarkerId') -and $PSBoundParameters.ContainsKey('VmModelSku') -and $PSBoundParameters.ContainsKey('DiskSku') -and $PSBoundParameters.ContainsKey('ActiveDirectoryId') -and $PSBoundParameters.ContainsKey('uagDeploymentId') -and $PSBoundParameters.ContainsKey('ProviderInstanceId') -and $PSBoundParameters.ContainsKey('DesktopAdminUsername') -and $PSBoundParameters.ContainsKey('DesktopAdminPassword') -and $PSBoundParameters.ContainsKey('ComputerOU'))) {
                    Write-Host -ForegroundColor Red "New-HCSPool: Mandatory parameters missing - please check if one of OrgId,PoolName,PoolType,ImageId,MarkerId,VmModelSku,DiskSku,ActiveDirectoryId,uagDeploymentId,ProviderInstanceId,DesktopAdminUsername,DesktopAdminPassword,ComputerOU is missing"
                    return
                }

                $PrefferedNetworks = (Get-HCSNetworks -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId -Environment Azure -Preffered $true).desktop
        
                # Disk Encryption JSON
                $diskEncryptionhash = @{ enabled = $DiskEncryption }
                $diskEncryptionJson = $diskEncryptionhash | ConvertTo-Json -Depth 4

                Write-Verbose "Disk encryption JSON: $diskEncryptionJson"

                # Reuse VM ID
                $ReuseVmId = $ReuseVmId.ToString().ToLower()

                # Availability Zone
                $AvailabilityZone = $AvailabilityZone.ToString().ToLower()

                # VM Size SKU
                try {
                    $VmsizeSkuJson = Get-HCSAzureVmSkus -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId -VmSize $VmModelSku
                    if ($VmsizeSkuJson.id -ne $VmModelSku) {
                        Write-Host -ForegroundColor Red "Get-HCSAzureVmSkus : Unable to retrieve VMSize details, please recheck the VM Size and try again"
                        return
                    }
                }
                catch {
                    Write-Host -ForegroundColor Red "Get-HCSAzureVmSkus : Unable to retrieve VMSize details, please recheck the VM Size and try again"
                    return
                }

                Write-Verbose "VM Size SKU JSON: $VmsizeSkuJson"

                # Disk SKU
                try {
                    $DiskSizeSkus = Get-HCSAzureDiskSkus -OrgId $OrgId -ProviderInstanceId $ProviderInstanceId -VmSize $VmModelSku
                    if ($null -eq $DiskSizeSkus) {
                        Write-Host -ForegroundColor Red "New-HCSPool: Unable to retrieve DiskSku details, please check provided DiskSku and try again"
                        return
                    }
                    $DiskSizeSkuJson = $DiskSizeSkus | Where-Object { $_.id -eq $DiskSku }
                }
                catch {
                    Write-Host -ForegroundColor Red "New-HCSPool: Unable to retrieve DiskSku details, please check provided DiskSku and try again"
                    return
                }

                Write-Verbose "Disk SKU JSON: $DiskSizeSkuJson"

                # Spare Policy
                $sparePolicyHash = if ($ProvisioningType -eq "UP_FRONT") {
                    @{ description = ""; limit = $MaximumVm; max = $MaximumVm; min = $MaximumVm }
                }
                else {
                    @{ description = ""; limit = $MaximumVm; max = $MaximumSpareVm; min = $MinSpareVm }
                }
                $sparePolicyJson = $sparePolicyHash | ConvertTo-Json -Depth 4

                Write-Verbose "Spare policy JSON: $sparePolicyJson"

                # Decrypt Password
                $decryptPassArray = (ConvertFrom-SecureString $DesktopAdminPassword -AsPlainText).ToCharArray()
                $decryptPassJson = $decryptPassArray | ConvertTo-Json -Depth 4

                Write-Verbose "Decrypted password JSON: $decryptPassJson"

                # Validate Image and Marker IDs
                try {
                    $Imagevalidation = Get-HCSImageMarkers -OrgId $OrgId -ImageId $ImageId -MarkerId $MarkerId
                    if ($Imagevalidation.imageId -ne $ImageId) {
                        Write-Host -ForegroundColor Red "New-HCSPool : Please validate ImageId & MarkerId details"
                        return
                    }
                }
                catch {
                    Write-Host -ForegroundColor Red "New-HCSPool : Please validate ImageId & MarkerId details"
                    return
                }

                # Validate Image OS compatibility with PoolType
                try {
                    $ImageDetails = Get-HCSImages -ImageId $ImageId
                    Write-Verbose "Image Details - $($ImageDetails | ConvertTo-Json -Depth 2)"
                    
                    if ($ImageDetails) {
                        # Check if image supports multi-session
                        $isMultiSessionSupported = $ImageDetails.multiSession -eq $true
                        
                        # Validate PoolType compatibility with image
                        if ($PoolType -eq 'MULTI_SESSION' -and -not $isMultiSessionSupported) {
                            Write-Host -ForegroundColor Red "New-HCSPool: The selected image '$($ImageDetails.name)' does not support MULTI_SESSION pool type. This image only supports DEDICATED or FLOATING pool types."
                            return
                        }
                        
                        Write-Verbose "New-HCSPool: Image '$($ImageDetails.name)' validation passed for PoolType: $PoolType (MultiSession Supported: $isMultiSessionSupported)"
                    }
                }
                catch {
                    Write-Host -ForegroundColor Yellow "New-HCSPool: Unable to validate image OS compatibility. Proceeding with pool creation."
                    Write-Verbose "Image validation error: $($_.Exception.Message)"
                }

                # Set VM Name Pattern
                $vmNamePattern = if ($PSBoundParameters.ContainsKey('VmNamePrefix')) {
                    $VmNamePrefix
                }
                else {
                    $name = $PoolName -replace '^[^a-zA-Z]+', '' -replace '[^a-zA-Z0-9-]', ''
                    $trimmedName = $name.Substring(0, [Math]::Min($name.Length, 10))
                    "$trimmedName-"
                }

                Write-Verbose "VM Name Pattern: $vmNamePattern"

                # Proxy Handling and Agent Customization with correct demSettingId field
                if ($PSBoundParameters.ContainsKey('ProxyServer') -and $PSBoundParameters.ContainsKey('ProxyPort')) {
                    $proxyhttp = "http://$ProxyServer" + ":" + "$ProxyPort"
                    $ProxyInfoHash = @{ bypass = ""; server = $proxyhttp }
                    $ProxyInfoJson = $ProxyInfoHash | ConvertTo-Json -Depth 4
                    Write-Verbose "Proxy Info JSON: $ProxyInfoJson"
                    $agentCustomizationHash = @{ 
                        demSettingId = if ($PSBoundParameters.ContainsKey('DEMId')) { $DEMId } else { "" }
                        proxyInfo    = $ProxyInfoHash 
                    }

                }
                elseif (!$PSBoundParameters.ContainsKey('ProxyServer') -and $PSBoundParameters.ContainsKey('ProxyPort')) {
                    Write-Host -ForegroundColor Red "New-HCSPool: ProxyServer is a mandatory parameter when ProxyPort is specified"
                    return

                }
                elseif ($PSBoundParameters.ContainsKey('ProxyServer') -and !$PSBoundParameters.ContainsKey('ProxyPort')) {
                    Write-Host -ForegroundColor Red "New-HCSPool: ProxyPort is a mandatory parameter when ProxyServer is specified"
                    return

                }
                else {
                    $agentCustomizationHash = @{ 
                        demSettingId = if ($PSBoundParameters.ContainsKey('DEMId')) { $DEMId } else { "" }
                    }
                }
        
                $agentCustomizationJson = $agentCustomizationHash | ConvertTo-Json -Depth 4

                Write-Verbose "Agent Customization JSON: $agentCustomizationJson"

                # Networks
                if ($PSBoundParameters.ContainsKey('SubnetId')) {
                    try {
                        $networksJson = $PrefferedNetworks | Where-Object { $SubnetId -contains $_.id }
                    }
                    catch {
                        Write-Host -ForegroundColor Red "New-HCSPool: Unable to retrieve Preffered networks"
                        return
                    }
                }
                else {
                    $networksJson = $PrefferedNetworks
                }
        
                $networksJsonHash = $networksJson | ConvertTo-Json -Depth 6 | ConvertFrom-Json -AsHashtable
                Write-Verbose "Networks JSON Hash: $networksJsonHash"

                # Payload Creation
                $commonPayload = @{
                    availabilityZoneEnabled = $AvailabilityZone
                    description             = $Description
                    imageReference          = @{ streamId = $ImageId; markerId = $MarkerId }
                    agentCustomization      = $agentCustomizationHash
                    name                    = $PoolName
                    networks                = @($networksJsonHash)
                    diskSizeInGB            = $DiskSizeInGB
                    diskEncryption          = $diskEncryptionhash
                    sparePolicy             = $sparePolicyHash
                    vmLicenseType           = "WINDOWS_CLIENT"
                    infrastructure          = @{
                        vmSkus   = @($VmsizeSkuJson)
                        diskSkus = @($DiskSizeSkuJson)
                    }
                    reuseVmId               = $ReuseVmId
                    computerAccountOU       = $ComputerOU
                    activeDirectoryId       = $ActiveDirectoryId
                    uagDeploymentId         = $uagDeploymentId
                    orgId                   = $OrgId
                    providerInstanceId      = $ProviderInstanceId
                    resourceTags            = @{}
                    licenseProvided         = $true
                    vmNamePattern           = $vmNamePattern
                    desktopAdminUsername    = $DesktopAdminUsername
                    desktopAdminPassword    = $decryptPassArray
                    templateType            = $PoolType
                }

                # Add osType (WINDOWS only supported)
                $commonPayload.osType = "WINDOWS"

                # Add SessionsPerVm with validation
                if ($PoolType -eq 'MULTI_SESSION') {
                    if ([int]$SessionsPerVm -lt 1) {
                        Write-Host -ForegroundColor Red "New-HCSPool: SessionsPerVm must be a positive integer (minimum 1)"
                        return
                    }
                    $commonPayload.sessionsPerVm = [int]$SessionsPerVm
                }
                else {
                    $commonPayload.sessionsPerVm = 1
                }

                # Add TimeZone settings
                $commonPayload.templateTimeZone = @{
                    timeZone           = $TimeZone
                    dayLightDisabled   = $DayLightDisabled
                }

                # Add Post Customization Script
                $commonPayload.postCustomizationScript = @{
                    scriptPath                = if ($PSBoundParameters.ContainsKey('PostCustomizationScriptPath')) { $PostCustomizationScriptPath } else { "" }
                    scriptParam               = if ($PSBoundParameters.ContainsKey('PostCustomizationScriptParam')) { $PostCustomizationScriptParam } else { "" }
                    scriptExecutionTimeSecs   = if ($PSBoundParameters.ContainsKey('PostCustomizationScriptExecutionTimeSecs')) { $PostCustomizationScriptExecutionTimeSecs } else { $null }
                    failOnStartupError        = $PostCustomizationFailOnStartupError
                }

                # Add strictReuseVmId (inverse of ReuseVmId)
                $strictReuseVmId = if ($ReuseVmId -eq $true) { $false } else { $false }
                $commonPayload.strictReuseVmId = $strictReuseVmId

                # Pool type-specific settings (DEDICATED only)
                if ($PoolType -eq 'DEDICATED') {
                    # Add TimeZone settings only for DEDICATED pools
                    $commonPayload.templateTimeZone = @{
                        timeZone           = $TimeZone
                        dayLightDisabled   = $DayLightDisabled
                    }

                    # Add Hibernation settings for DEDICATED pools with enabled flag
                    if ($PSBoundParameters.ContainsKey('Hibernation') -and $Hibernation) {
                        $commonPayload.hibernateSettings = @{ enabled = $true }
                    }
                    else {
                        $commonPayload.hibernateSettings = @{ enabled = $false }
                    }
                }
                else {
                    # For FLOATING and MULTI_SESSION pools, hibernateSettings is empty object
                    $commonPayload.hibernateSettings = @{}
                }

                # Update flags with correct structure
                $commonPayload.flags = @{
                    azureHybridJoinEnabled = $AzureHybridJoinEnabled
                }
                $payloadJson = $commonPayload | ConvertTo-Json -Depth 6
                Write-Verbose "Final Payload JSON: $payloadJson"

            }
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "New-HCSPool: Pool Creation Request for $PoolName failed for JsonInput generation"
            Write-Host -ForegroundColor Red ($_ | Out-String)
            return
        }


        try {
            $urlPool = "https://cloud-sg.horizon.omnissa.com/admin/v3/templates?ignore_warnings=true"
            Write-Verbose "Invoke-RestMethod -Uri $urlPool -Method POST -Headers $headers -Body $payloadJson -ErrorAction Stop"
            $dataCreatePool = Invoke-RestMethod -Uri $urlPool -Method POST -Headers $headers -Body $payloadJson -ErrorAction Stop

            Write-Verbose  "New-HCSPool: Pool '$PoolName' creation request submitted successfully"
            return $dataCreatePool
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "New-HCSPool: Pool Creation Request for $PoolName failed"
            Write-Host -ForegroundColor Red ($_ | Out-String)
            return
        }
    }
}

function Set-HCSPool {
    <#  
        .SYNOPSIS  
            patch the pool with provided properties
        .DESCRIPTION  
            patch the pool with provided properties
            This cmdlet helps to updating below details 
             - SessionperVM in MULTI_SESSION pools
             - Increase or Decrease the count vm's based on Provisioning Type
             - Update the image & marker
             - Add the new resource tags
        .PARAMETER OrgId
            The long OrgId for the organization. Please copy and input the OrgId into this parameter.  
        .PARAMETER PoolId
            poolId of the pool -  Get-HCSPool will help              
        .PARAMETER PoolType
            Provide the poolType - allowed values are 'FLOATING', 'DEDICATED', 'MULTI_SESSION'
        .PARAMETER SessionsPerVm
            How many sessions can be possible in a VM , For Muiltisession Pools this parameter can be configurable
            For Dedicated & Floating pools this values shoubde set to 1
        .PARAMETER ProxyServer
            proxy server IP / Hostname for agent to Horizon Cloud ControlPlane communication
        .PARAMETER ProxyPort
            proxy servver port
        .PARAMETER Description
            Pool description
        .PARAMETER ImageId
            provide the mageId from which pool VMs needs to be created . Get-HCSImage will help 
        .PARAMETER MarkerId
            provide the MarkerId of the ImageId from which pool VMs needs to be created . Get-HCSImage will help 
        .PARAMETER VmModelSku
            Provide the VmModel - Ex: Standard_A4_v2
        .PARAMETER DiskSku
            Provide the DiskSku - allowed values are 'Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'Standard_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'UltraSSD_LRS'
        .PARAMETER SubnetId
            Provide the SubnetId Ex: "/subscriptions/xxx-34a2-4a23-x9f7-254xxxfb3/resourceGroups/HCS_DEVOPS_RG_01/providers/Microsoft.Network/virtualNetworks/HCS_DEVOPS_CENTRAL_VNET_01/subnets/VDI01"
            (Get-HCSNetworks -OrgId $OrgId -ProviderId $ProviderId -Environment Azure -Preffered $true).desktop can help in getting the information
            if the SubnetId not provided then cmdlet take the preffered networks on the provider as input
        .PARAMETER ProvisioningType
            Provide the ProvisioningType - allowed values are 'ON_DEMAND', 'UP_FRONT'
        .PARAMETER MinSpareVm
            Minimum number of spare/unassigned VM's to be always available in a pool
            Default value is set to 1 and can be modified after pool creation
        .PARAMETER MaximumSpareVm
            Maximum number of spare/unassigned VM's can be possible in a pool
            Default value is set to 1 and can be modified after pool creation
        .PARAMETER MaximumVm
            Maximum number of VM's can be provisioned in the pool
            Default value is set to 1 and can be modified after pool creation
        .PARAMETER DiskEncryption
            The Boolean value defaults to $false. Set it to $true to enable the DiskEncryption.
        .PARAMETER AvailabilityZone
            The Boolean value defaults to $false. Set it to $true to enable the AvailabilityZone.
        .PARAMETER DEMId
            if DEM is configured , provide the DEM ID
            if the DEM ID is passwed ,DEM uses NOAD mode hence if DEM is delivered through group polices then don't specify this parameter
        .EXAMPLE
            # Update SessionsPerVM
                set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b -PoolType MULTI_SESSION -SessionsPerVm 10
            # Update Description
                Set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b  -Description "updated using powershell"
            # Update VMSku & DiskSku
                Set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b -PoolType MULTI_SESSION -VmModelSku "Standard_F2s_v2" -DiskSku StandardSSD_LRS
            # Update Spare policy
                set-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 6718c5ee3ff7ef2d0a4f313b -PoolType MULTI_SESSION -MinSpareVm 1 -MaximumVm 3 -MaximumSpareVm 2 -ProvisioningType ON_DEMAND
            # using in pipeline , pools piped from Get-HCSPool will automatically bind PoolId and OrgId
                Get-HCSPool -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId 666a66a9fa7cdf1fbf6618be | Set-HCSPool -MaximumVm 4 -ProvisioningType ON_DEMAND -MinSpareVm 1 -MaximumSpareVm 2


    #>

    param(

        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [string]$OrgId,

        [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('id')]
        [string]$PoolId,

        [Parameter(Mandatory = $false)]
        [ValidateSet('FLOATING', 'DEDICATED', 'MULTI_SESSION')]
        [string]$PoolType,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$SessionsPerVm,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$ProxyServer,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [int]$ProxyPort,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$Description,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$ImageId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$MarkerId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [ValidateSet('ON_DEMAND', 'UP_FRONT')]
        [string]$ProvisioningType = "UP_FRONT",

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [ValidateSet('Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'Standard_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'UltraSSD_LRS')]
        [string]$DiskSku,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [ValidatePattern("^Standard_[A-Za-z0-9]+$")]
        [string]$VmModelSku,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$SubnetId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [object]$DiskEncryption,
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [object]$AvailabilityZone,
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$DEMId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [int]$MinSpareVm,
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [int]$MaximumSpareVm,
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [int]$MaximumVm


    )

    process {

        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }
        
        if ($input) {
            Write-Verbose "Value from pipeline: $_"
        }
        else {
            Write-Verbose "No pipeline input" 
        }
     

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "$tokenExpiry"
        if ((Get-Date).AddMinutes(5) -lt $tokenExpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        # Payload Creation
        $commonPayload = @{}
        #find the pool information
        $poolInfo = Get-HCSPool -OrgId $OrgId -poolId $PoolId
        Write-Verbose "Pool Information - $poolInfo "

        # Convert DiskEncryption from object/bool to bool if needed - only if explicitly provided or has truthy value
        if ($PSBoundParameters.ContainsKey('DiskEncryption') -and $DiskEncryption -ne $null) {
            if ($DiskEncryption -is [bool]) {
                $DiskEncryption = $DiskEncryption
            }
            elseif ($DiskEncryption -is [int]) {
                $DiskEncryption = [bool]$DiskEncryption
            }
            elseif ($DiskEncryption -is [PSObject] -and $DiskEncryption.enabled -ne $null) {
                $DiskEncryption = [bool]$DiskEncryption.enabled
            }
            else {
                $DiskEncryption = [bool]$DiskEncryption
            }
        }

        # Convert AvailabilityZone from object/bool to bool if needed - only if explicitly provided or has truthy value
        if ($PSBoundParameters.ContainsKey('AvailabilityZone') -and $AvailabilityZone -ne $null) {
            if ($AvailabilityZone -is [bool]) {
                $AvailabilityZone = $AvailabilityZone
            }
            elseif ($AvailabilityZone -is [int]) {
                $AvailabilityZone = [bool]$AvailabilityZone
            }
            elseif ($AvailabilityZone -is [PSObject]) {
                $AvailabilityZone = [bool]$AvailabilityZone
            }
            else {
                $AvailabilityZone = [bool]$AvailabilityZone
            }
        }

        # Proxy Handling
        if ($PSBoundParameters.ContainsKey('ProxyServer') -and $PSBoundParameters.ContainsKey('ProxyPort')) {
            $proxyhttp = "http://$ProxyServer" + ":" + "$ProxyPort"
            $ProxyInfoHash = @{ bypass = ""; server = $proxyhttp }
            $ProxyInfoJson = $ProxyInfoHash | ConvertTo-Json -Depth 4
            Write-Verbose "Proxy Info JSON: $ProxyInfoJson"
            $agentCustomizationHash = @{ DEMId = $DEMId; proxyInfo = $ProxyInfoHash }

        }
        elseif (!$PSBoundParameters.ContainsKey('ProxyServer') -and $PSBoundParameters.ContainsKey('ProxyPort')) {
            Write-Host -ForegroundColor Red "Set-HCSPool : ProxyServer is a mandatory parameter when ProxyPort is specified"
            return

        }
        elseif ($PSBoundParameters.ContainsKey('ProxyServer') -and !$PSBoundParameters.ContainsKey('ProxyPort')) {
            Write-Host -ForegroundColor Red "Set-HCSPool : ProxyPort is a mandatory parameter when ProxyServer is specified"
            return

        }
        else {
            if ($PSBoundParameters.ContainsKey('DEMId')) {
                $agentCustomizationHash = @{ DEMId = $DEMId }
            }
        }

        # Disk Encryption
        if ($PSBoundParameters.ContainsKey('DiskEncryption')) {
            $diskEncryptionhash = @{ enabled = $DiskEncryption }
            $diskEncryptionJson = $diskEncryptionhash | ConvertTo-Json -Depth 4
            Write-Verbose "$diskEncryptionJson"
        }

        # VmModel & DiskSku change
        if ($PSBoundParameters.ContainsKey('VmModelSku') -and $PSBoundParameters.ContainsKey('DiskSku')) {
            $providerId = $poolInfo.providerInstanceId
            Write-Verbose "Pool ProviderId - $providerId "
            # VM Size SKU
            try {
                $VmsizeSkuJson = Get-HCSAzureVmSkus -OrgId $OrgId -providerId $providerId -VmSize $VmModelSku
                if ($VmsizeSkuJson.id -ne $VmModelSku) {
                    Write-Host -ForegroundColor Red "Set-HCSPool : Unable to retrieve VMSize details, please recheck the VM Size and try again"
                    return
                }
            }
            catch {
                Write-Host -ForegroundColor Red "Set-HCSPool : Unable to retrieve VMSize details, please recheck the VM Size and try again"
                return
            }
            Write-Verbose "VM Size SKU JSON: $VmsizeSkuJson"
            # Disk SKU
            try {
                $DiskSizeSkus = Get-HCSAzureDiskSkus -OrgId $OrgId -providerId $ProviderId -VmSize $VmModelSku
                if ($null -eq $DiskSizeSkus) {
                    Write-Host -ForegroundColor Red "Set-HCSPool: Unable to retrieve DiskSku details, please check provided DiskSku and try again"
                    return
                }
                $DiskSizeSkuJson = $DiskSizeSkus | Where-Object { $_.id -eq $DiskSku }
            }
            catch {
                Write-Host -ForegroundColor Red "Set-HCSPool: Unable to retrieve DiskSku details, please check provided DiskSku and try again"
                return
            }
            Write-Verbose "Disk SKU JSON: $DiskSizeSkuJson"
        }
        elseif (!$PSBoundParameters.ContainsKey('VmModelSku') -and $PSBoundParameters.ContainsKey('DiskSku')) {
            Write-Host -ForegroundColor Red "Set-HCSPool : VmModelSku is mandatory with DiskSku"
            return
        }
        elseif ($PSBoundParameters.ContainsKey('VmModelSku') -and !$PSBoundParameters.ContainsKey('DiskSku')) {
            Write-Host -ForegroundColor Red "Set-HCSPool : DiskSku is mandatory with VmModelSku"
            return
        }

        # Spare Policy
        if (!$PSBoundParameters.ContainsKey('ProvisioningType')) {
            if ($PSBoundParameters.ContainsKey('MinSpareVm') -or $PSBoundParameters.ContainsKey('MaximumSpareVm') -or $PSBoundParameters.ContainsKey('MaximumVm')) {
                Write-Host -ForegroundColor Red "Set-HCSPool: For Spare Policy update, ProvisioningType is a mandatory parameter."
                return
            }
        }

        if ($PSBoundParameters.ContainsKey('ProvisioningType')) {
            switch ($ProvisioningType) {
                "UP_FRONT" {
                    if ($PSBoundParameters.ContainsKey('MaximumVm') -and -not ($PSBoundParameters.ContainsKey('MinSpareVm') -or $PSBoundParameters.ContainsKey('MaximumSpareVm'))) {
                        $sparePolicyHash = @{
                            description = ""
                            limit       = $MaximumVm
                            max         = $MaximumVm
                            min         = $MaximumVm
                        }
                    }
                    else {
                        Write-Host -ForegroundColor Red "Set-HCSPool: When ProvisioningType is 'UP_FRONT', only MaximumVm is an allowed parameter."
                        return
                    }
                }
                "ON_DEMAND" {
                    if ($PSBoundParameters.ContainsKey('MaximumVm') -and $PSBoundParameters.ContainsKey('MinSpareVm') -and $PSBoundParameters.ContainsKey('MaximumSpareVm')) {
                        $sparePolicyHash = @{
                            description = ""
                            limit       = $MaximumVm
                            max         = $MaximumSpareVm
                            min         = $MinSpareVm
                        }
                    }
                    else {
                        Write-Host -ForegroundColor Red "Set-HCSPool: When ProvisioningType is 'ON_DEMAND', MinSpareVm, MaximumSpareVm, and MaximumVm are mandatory parameters."
                        return
                    }
                }
                default {
                    Write-Host -ForegroundColor Red "Set-HCSPool: Invalid ProvisioningType. Supported values are 'UP_FRONT' and 'ON_DEMAND'."
                    return
                }
            }
            $commonPayload.sparePolicy = $sparePolicyHash                    
            $sparePolicyJson = $sparePolicyHash | ConvertTo-Json -Depth 4
            Write-Verbose "Spare policy JSON: $sparePolicyJson"
        }


        # Validate Image and Marker IDs
        if ($PSBoundParameters.ContainsKey('ImageId') -and $PSBoundParameters.ContainsKey('MarkerId')) {
            try {
                $Imagevalidation = Get-HCSImageMarkers -OrgId $OrgId -ImageId $ImageId -MarkerId $MarkerId
                if ($Imagevalidation.imageId -ne $ImageId) {
                    Write-Host -ForegroundColor Red "Set-HCSPool : Please validate ImageId & MarkerId details"
                    return
                }
            }
            catch {
                Write-Host -ForegroundColor Red "Set-HCSPool : Please validate ImageId & MarkerId details"
                return
            }    
        }
        elseif (!$PSBoundParameters.ContainsKey('ImageId') -and $PSBoundParameters.ContainsKey('MarkerId')) {
            Write-Host -ForegroundColor Red "Set-HCSPool : Please provide ImageId"
            return
        }
        elseif ($PSBoundParameters.ContainsKey('ImageId') -and !$PSBoundParameters.ContainsKey('MarkerId')) {
            Write-Host -ForegroundColor Red "Set-HCSPool : Please provide MarkerId"
            return
        }

        # Networks
        if ($PSBoundParameters.ContainsKey('SubnetId')) {
            $ProviderIdVal = $poolInfo.providerInstanceId
            Write-Verbose "Pool ProviderInstanceId - $ProviderIdVal"
            $PrefferedNetworks = (Get-HCSNetworks -OrgId $OrgId -ProviderId $ProviderIdVal -Environment Azure -Preffered $true).desktop
            Write-Verbose "preffered networks - $PrefferedNetworks"
            try {
                $networksJson = $PrefferedNetworks | Where-Object { $SubnetId -contains $_.id }
            }
            catch {
                Write-Host -ForegroundColor Red "Set-HCSPool: Unable to retrieve Preffered networks"
                return
            }
            $networksJsonHash = $networksJson | ConvertTo-Json -Depth 6 | ConvertFrom-Json -AsHashtable
            Write-Verbose "Networks JSON Hash: $networksJsonHash"
        }
        

        # Actual payload creation for PATCH call

        if ($PSBoundParameters.ContainsKey('SessionsPerVm')) {
            if ([int]$SessionsPerVm -lt 1) {
                Write-Host -ForegroundColor Red "Set-HCSPool: SessionsPerVm must be a positive integer (minimum 1)"
                return
            }
            if ($poolInfo.templateType -eq 'MULTI_SESSION') {
                $commonPayload.sessionsPerVm = [int]$SessionsPerVm
            }
            elseif ($PSBoundParameters.ContainsKey('PoolType')) {
                # Only show warning if user explicitly provided PoolType and it's not MULTI_SESSION
                $commonPayload.sessionsPerVm = 1
                write-Host -ForegroundColor Yellow "Set-HCSPool: SessionsPerVm is only applicable for MULTI_SESSION pool type, hence setting it to 1 for other pool types" 
            }
        }


        if ($Description) {
            $commonPayload.description = $Description
        }
        
        if ($ImageId -or $MarkerId) {
            $commonPayload.imageReference = @{ streamId = $ImageId; markerId = $MarkerId }
        }

        if ($VmModelSku -or $DiskSku) {
            $commonPayload.infrastructure = @{
                vmSkus   = @($VmsizeSkuJson)
                diskSkus = @($DiskSizeSkuJson)
            }
        }

        if ($DiskEncryption) {
            $commonPayload.diskEncryption = $diskEncryptionhash
        }

        if ($SubnetId) {
            $commonPayload.networks = @($networksJsonHash)
        }

        if ($AvailabilityZone) {
            $commonPayload.availabilityZoneEnabled = $AvailabilityZone
        }
        
        $payloadJson = $commonPayload | ConvertTo-Json -Depth 6
        Write-Verbose "Final Payload JSON: $payloadJson"

        # Trigger API call with above constructed payload based on selection
        try {
            $urlPool = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$PoolId" + "?" + "ignore_warnings=true&org_id=$OrgId"
            Write-Verbose " Patch URL --> (Invoke-RestMethod -Uri $urlPool -Method PATCH -Headers $headers -Body $payloadJson -ErrorAction Stop) "
            $dataPatchPool = Invoke-RestMethod -Uri $urlPool -Method PATCH -Headers $headers -Body $payloadJson -ErrorAction Stop
            Write-Host -ForegroundColor Green "Set-HCSPool: Pool update request submitted successfully for PoolId: $PoolId"
            return $dataPatchPool
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "Set-HCSPool: Pool Update Request failed"
            Write-Host -ForegroundColor Red ($_ | Out-String)
            return
        }
    }

}

function Confirm-HCSPoolId {
    <#
    .SYNOPSIS
        Private helper. Validates that each provided PoolId exists in the org.
    .DESCRIPTION
        Calls the admin API to verify each PoolId. Returns an array of invalid PoolIds.
        Not exported - for internal use only.
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true)]
        [String[]]$PoolId,

        [Parameter(Mandatory = $false)]
        [String]$OrgId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    $invalidPools = @()
    foreach ($id in $PoolId) {
        $url = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$id" + "?org_id=$OrgId"
        Write-Verbose "Confirm-HCSPoolId: Validating PoolId '$id' - URL: $url"
        try {
            $null = Invoke-RestMethod -Uri $url -Method GET -Headers $headers -ErrorAction Stop
            Write-Verbose "Confirm-HCSPoolId: PoolId '$id' is valid"
        }
        catch {
            Write-Verbose "Confirm-HCSPoolId: PoolId '$id' is invalid or not found"
            $invalidPools += $id
        }
    }
    return $invalidPools
}


# --- Pool Group related functions ---

function Get-HCSPoolGroup {
    <#
    .SYNOPSIS
        Gets the Horizon next-gen Pool Group details.
    .DESCRIPTION
        Retrieves information about the pool groups created in the next-gen system with configured properties.
        It can fetch all pool groups details or specific pool group details based on PoolGroup Id.
        Use -Summary for a quick overview of pool group metrics.
    .PARAMETER OrgId
        Organization ID (long OrgId).
    .PARAMETER PoolGroupId
        PoolGroupID for a specific pool group.
    .PARAMETER PoolGroupName
        PoolGroup Name for a specific pool group.
    .PARAMETER IncludeInternalPools
        Boolean to include internal pools in the results.
    .PARAMETER IncludeDisabledPools
        Boolean to include disabled pools in the results.
    .PARAMETER PoolId
        Provide the poolID(s) of the pool(s) to filter pool groups.
    .PARAMETER Summary
        If specified, returns a summary view with key metrics including sessions, connection details, and SSO status.
    .PARAMETER ExportFriendly
        When used with -Summary, returns objects suitable for CSV export instead of formatted table output.
    .PARAMETER Applications
        When specified, retrieves the applications assigned to the Pool Group. Requires -PoolGroupId.
        Returns a flat summary by default; use -Detailed for the full raw API response.
    .PARAMETER Detailed
        When used with -Applications, returns the complete raw API response objects for each application entry.
    .EXAMPLE
        Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000
    .EXAMPLE
        Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId 66a2334g33xxxx
    .EXAMPLE
        # Get summary view of All Pool Groups with key metrics

            Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary

    .EXAMPLE
        # Export Pool Group Summary to CSV

            Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary -ExportFriendly | Export-Csv -Path "poolgroups-summary.csv" -NoTypeInformation

    .EXAMPLE
        # Get applications assigned to a Pool Group
        Get-HCSPoolGroup -PoolGroupId "699736406808cbba4425ccff" -Applications

    .EXAMPLE
        # Get full raw application details for a Pool Group
        Get-HCSPoolGroup -PoolGroupId "699736406808cbba4425ccff" -Applications -Detailed

    .EXAMPLE

        # Get limited / basic details of All Pool Groups

            Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}},@{N="Pool Name";E={$_.templates.name}} | ft -AutoSize

        # Get Pool Group Details with PowerPolicy Modes

            Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}},@{N="Pool Name";E={$_.templates.name}},@{N="PowerPolicy Mode";E={$mode=$_.powerPolicy.occupancyPresetMode;if($mode -eq "DISABLED"){"Non-Occupancy"}else{"Occupancy"}}} | ft -AutoSize
        
        # Get Pool Group sessions details

            Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,id,Type,@{N="PoolGroup Type";E={$_.templateType}},@{N="Total Possible Sessions";E={$_.reportedCapacity.provisionedSessions}},@{N="Total Assigned Sessions";E={$_.reportedCapacity.usedSessions}},@{N="Current Active Sessions(Connected+Disconnected)";E={$_.reportedCapacity.consumedSessions}} | ft -AutoSize 
    #>
    [CmdletBinding(DefaultParameterSetName = 'OrgId')]
    Param(
    [ValidateNotNullOrEmpty()]
    [Parameter(Mandatory = $false, ParameterSetName = 'OrgId')]
    [String]$OrgId,

    [ValidateNotNullOrEmpty()]
    [Parameter(Mandatory = $false)]
    [String]$IncludeInternalPools,
    [String]$IncludeDisabledPools,
    [String]$PoolGroupId,
    [String]$PoolGroupName,

    [Parameter(Mandatory = $false)]
    [string[]]$PoolId,

    [Parameter(Mandatory = $false)]
    [switch]$Summary,

    [Parameter(Mandatory = $false)]
    [switch]$ExportFriendly,

    [Parameter(Mandatory = $false)]
    [switch]$Applications,

    [Parameter(Mandatory = $false)]
    [switch]$Detailed
    )

    # Authorization header
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "*/*"
    }
    
    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Parameter validation
    if ($ExportFriendly -and -not $Summary) {
        Write-Host -ForegroundColor Red "The -ExportFriendly parameter can only be used with -Summary"
        return
    }
    if ($Detailed -and -not $Applications) {
        Write-Host -ForegroundColor Red "Get-HCSPoolGroup: -Detailed can only be used with -Applications"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # -Applications: retrieve apps assigned to the Pool Group and return early
    if ($Applications) {
        if (-not $PSBoundParameters.ContainsKey('PoolGroupId') -or -not $PoolGroupId) {
            Write-Host -ForegroundColor Red "Get-HCSPoolGroup: -PoolGroupId is required when using -Applications."
            return
        }

        $appsHeaders = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'Accept'        = 'application/json'
        }
        $appsBody = @{ poolAppMappings = @(@{ poolId = $PoolGroupId }) } | ConvertTo-Json -Depth 5
        Write-Verbose "Applications body: $appsBody"

        try {
            $page    = 0
            $allApps = [System.Collections.Generic.List[object]]::new()
            $isLast  = $false

            do {
                $pagedUrl = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools/apps" + "?size=1000&page=$page&sort=null"
                Write-Verbose "Fetching page $page - URL: $pagedUrl"
                $appsResponse = Invoke-RestMethod -Uri $pagedUrl -Method POST -Headers $appsHeaders -ContentType 'application/json' -Body $appsBody -ErrorAction Stop

                if ($appsResponse.content) {
                    $allApps.AddRange([object[]]$appsResponse.content)
                }
                $isLast = if ($appsResponse.PSObject.Properties.Name -contains 'last') { [bool]$appsResponse.last } else { $true }
                Write-Verbose "Page $page | Last: $isLast | Running total: $($allApps.Count)"
                $page++
            } while (-not $isLast)

            Write-Verbose "Total application entries retrieved: $($allApps.Count)"

            if ($Detailed) {
                return $allApps
            }
            else {
                return $allApps | ForEach-Object {
                    $firstApp = if ($_.applications -and $_.applications.Count -gt 0) { $_.applications[0] } else { $null }
                    [PSCustomObject]@{
                        AppDisplayName  = $_.appDisplayName
                        AppPublisher    = $_.appPublisher
                        ApplicationType = $_.applicationType
                        AppVersions     = if ($_.appVersions) { $_.appVersions -join ', ' } else { $null }
                        Disabled        = $_.disabled
                        AcsId           = if ($firstApp) { $firstApp.id } else { $null }
                        PoolId          = if ($firstApp -and $firstApp.templateIds) { $firstApp.templateIds[0] } else { $null }
                        AppGroupId      = $_.appGroupId
                    }
                }
            }
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSPoolGroup: Unable to retrieve applications for PoolGroupId '$PoolGroupId'"
            $errDetails = $_ | Out-String
            Write-Host $errDetails
            return
        }
    }

    # Build base API URL
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools" + "?" + "size=1000&org_id=$OrgId"
    
    # Modify query params based on user input
    $queryParams = @{}
    $queryParams["exclude_disabled_pools"] = $IncludeDisabledPools -eq $false
    $queryParams["include_internal_pools"] = $IncludeInternalPools -eq $true

    # Add specific PoolGroup by Name or PoolGroupId
    if ($PSBoundParameters.ContainsKey('PoolGroupId')) {
        $baseUrl = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools/$PoolGroupId" + "?" + "org_id=$OrgId"
    }
    elseif ($PSBoundParameters.ContainsKey('PoolGroupName')) {
        try {
            # Find PoolGroup Id based on PoolGroupName
            $responsePoolGroup = (Invoke-RestMethod -Uri "$baseUrl&exclude_disabled_pools=false&include_internal_pools=true" -Method Get -Headers $headers -ErrorAction Stop).content
            $PGId = ($responsePoolGroup | Where-Object { $_.name -like $PoolGroupName }).id
            Write-Verbose " $PoolGroupId is $PGId"
            $baseUrl = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools/$PGId" + "?" + "org_id=$OrgId"
        }
        catch {
            Write-Host -ForegroundColor Red "Unable to retrieve PoolGroup Id for the provided PoolGroupName."
            return
        }
    }

    # Send the API request
    try {
        Write-Verbose " Fianl queryParams -  $queryParams.GetEnumerator() "
        $finalUrl = $baseUrl + "&" + (($queryParams.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "&")

        # If PoolId is provided, build the search string for templates.id
        if ($PSBoundParameters.ContainsKey('PoolId') -and $PoolId) {
            $templateSearch = "templates.id `$in` " + ($PoolId -join ",")
            $finalUrl += "&search=" + [uri]::EscapeDataString($templateSearch)
        }

        Write-Verbose "Final constructed URL - $finalUrl"
        $finalResponse = (Invoke-RestMethod -Uri $finalUrl -Method Get -Headers $headers -ErrorAction Stop)
        if ($finalResponse.PSObject.Properties.Name -contains "content") {
            $poolGroups = $finalResponse.content
        }
        else {
            $poolGroups = $finalResponse
        }

        # Return summary or full details
        if ($Summary) {
            # Create summary view with readable short names
            $summaryInfo = @(foreach ($poolGroup in $poolGroups) {
                $templates    = @($poolGroup.templates | Where-Object { $_ })
                $poolCount    = $templates.Count

                # Truncate Pools / PoolId when there are multiple — show first + "… (+N more)"
                $templateNames = if ($poolCount -eq 0) {
                    ""
                } elseif ($poolCount -eq 1) {
                    $templates[0].name
                } else {
                    "$($templates[0].name) … (+$($poolCount - 1) more)"
                }

                $poolIdDisplay = if ($poolCount -eq 0) {
                    ""
                } elseif ($poolCount -eq 1) {
                    $templates[0].id
                } else {
                    "$($templates[0].id) … (+$($poolCount - 1) more)"
                }

                $provisionedSessions = $poolGroup.reportedCapacity.provisionedSessions
                $consumedSessions    = $poolGroup.reportedCapacity.consumedSessions
                $freeSessions        = [math]::Max(0, $provisionedSessions - $consumedSessions)
                $powerScheduleCount  = if ($poolGroup.PSObject.Properties.Name -contains 'powerPolicy' -and $null -ne $poolGroup.powerPolicy.powerSchedules) { @($poolGroup.powerPolicy.powerSchedules).Count } else { 0 }

                [PSCustomObject]@{
                    "PGId"           = $poolGroup.id
                    "PGName"         = $poolGroup.name
                    "Type"           = $poolGroup.type
                    "PGType"         = $poolGroup.templateType
                    "PoolCount"      = $poolCount
                    "Pools"          = $templateNames
                    "PoolId"         = $poolIdDisplay
                    "PowerSchedules" = $powerScheduleCount
                    "ProvSes"        = $provisionedSessions
                    "UsedSes"        = $poolGroup.reportedCapacity.usedSessions
                    "FreeSes"        = $freeSessions
                    "ConsSes"        = $consumedSessions
                    "ConsVMs"        = $poolGroup.reportedCapacity.consumedVMs
                    "SSO"            = $poolGroup.enableSSO
                }
            })

            # Return data based on output preference
            $numericColumns = @('PoolCount', 'PowerSchedules', 'ProvSes', 'UsedSes', 'FreeSes', 'ConsSes', 'ConsVMs')
            $columns        = $summaryInfo[0].PSObject.Properties.Name

            # Separator row
            $separatorRow = [PSCustomObject]@{}
            foreach ($col in $columns) { $separatorRow | Add-Member -NotePropertyName $col -NotePropertyValue '---' }

            # Total row — sum numeric columns, blank everything else, label PGId as 'Total'
            $totalRow = [PSCustomObject]@{}
            foreach ($col in $columns) {
                if ($col -eq 'PGId') {
                    $totalRow | Add-Member -NotePropertyName $col -NotePropertyValue 'Total'
                }
                elseif ($numericColumns -contains $col) {
                    $sum = [int]($summaryInfo | Measure-Object -Property $col -Sum).Sum
                    $totalRow | Add-Member -NotePropertyName $col -NotePropertyValue $sum
                }
                else {
                    $totalRow | Add-Member -NotePropertyName $col -NotePropertyValue ''
                }
            }

            if ($ExportFriendly) {
                # Return objects suitable for CSV export (includes totals row)
                return ($summaryInfo + $totalRow)
            } else {
                # Display formatted table for console — tier column visibility by terminal width
                # >= 220 : all columns
                # >= 160 : hide PoolId, PGType
                # >= 120 : hide PoolId, PGType, PGId, Pools
                #  < 120 : hide PoolId, PGType, PGId, Pools, SSO
                $windowWidth   = $host.UI.RawUI.WindowSize.Width
                $hiddenColumns = @()
                if ($windowWidth -lt 220) { $hiddenColumns += 'PGType', 'PoolId' }
                if ($windowWidth -lt 160) { $hiddenColumns += 'PowerSchedules', 'Pools' }
                if ($windowWidth -lt 120) { $hiddenColumns += 'SSO' }
                $displayColumns = $columns | Where-Object { $_ -notin $hiddenColumns }
                ($summaryInfo + $separatorRow + $totalRow) | Format-Table $displayColumns -AutoSize
            }
        }
        else {
            # Return full pool group details
            return $poolGroups
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Unable to retrieve Pool Group details"
        $errorDetails = $_ | Out-String
        Write-Host $errorDetails
    }
}

function Set-HCSPoolGroup {
    <#  
        .SYNOPSIS  
            Creates a New PoolGroup with provided parameters in next-gen Org  
        .DESCRIPTION  
            Creates a New PoolGroup with provided parameters in next-gen Org    
            If a JSON payload exists, there is no need to pass any parameters, as the cmdlet will read the information from the JSON file and create the pool accordingly.
            However, if the JSON parameters are not provided, you must pass the following mandatory parameters:
                rgId,Name,PoolGroupType,PoolType,PoolId,PowerManagementType,PowerManagementMode,AlwaysPoweredOnVMPercent,LogoffDisconnectedSessions
        .PARAMETER OrgId  
            The long OrgId for the organization. Please copy and input the OrgId into this parameter.  
        .PARAMETER PoolGroupName
            Name of the PoolGroup.
        .PARAMETER PoolId
            Provide the poolID of the pool to be associated with this poolGroup
        .PARAMETER DisplayName
            DisplayName of the PoolGroup , Name & displayname can be different
        .PARAMETER Description
            It's an optional parameter . provide a description for the pool if necessary 
        .PARAMETER EnableSSO
            Optional paramter - The Boolean value defaults to $true , if SSO not required on the specific poolgroup set it as $false
        .PARAMETER PowerManagementType
            Provide the PowerManagementType - allowed values are 'Occupancy', 'NonOccupancy'.
        .PARAMETER PowerManagementMode
            Provide the PowerManagementMode - allowed values are 'Performence', 'Balanced', 'Cost'.
            Performence - Optimized for Performence , Cost - Optimized for Cost and Balanced.
        .PARAMETER AlwaysPoweredOnVMPercent
            Provide the a value so that AlwaysPoweredOnVMPercent vm's will be always poweredON
        .PARAMETER PowerOffProtectMins
            Optional paramter - Provide the PowerOffProtectMins values - Maximum allowed value is 60 mins
            Default value is set to 30 mins.
        .PARAMETER PreferredClientType
            Optional paramter - Provide the PreferredClientType, allowed values are 'HORIZON_CLIENT', 'BROWSER'
            Default value is set to 'HORIZON_CLIENT'
        .PARAMETER SupportedDisplayProtocols
            Optional paramter and defaut to BLAST
        .PARAMETER Scope
            Optional paramter - Provide the Scope , allowed values are 'ALL_SITES', 'ONE_SITE'
            Default value is set to 'ALL_SITES'
        .PARAMETER connectionAffinity
            Optional paramter - Provide the connectionAffinity fro user logins . allowed values are 'NEAREST_SITE', 'HOME_SITE'
            Default value is set to 'NEAREST_SITE'
        .PARAMETER directConnect
            Optional paramter, The Boolean value defaults to $false. Set it to $true if UAG needs to be bypassed
        .PARAMETER ShowMachineName
            Optional paramter,The Boolean value defaults to $false. Set it to $true if Dedicated desktop name to be shown for user
            Applicable for Dedicated poolgroups
        .PARAMETER IdleSessionTimeout
            Optional paramter,Provide IdleSessionTimeout for the poolgroup
            Default value is set to '10080'
        .PARAMETER LogoffDisconnectedSessions
            Provide LogoffDisconnectedSessions, allowed values are 'IMMEDIATELY', 'NEVER', 'AFTER'
            If the parameter set to AFTER then "AutomaticLogoffMinutes" needs to be set
        .PARAMETER AutomaticLogoffMinutes
            Optional paramter,Provide AutomaticLogoffMinutes for the poolgroup
            Default value is set to '120'
        .PARAMETER MaximumSessionLifetime
            Optional paramter,Provide MaximumSessionLifetime for the poolgroup
            Default value is set to '10080'
        .PARAMETER PoolGroupId
            provide poolGroupID
        .PARAMETER EmptyApplicationSessionTimeoutMinutes
            provide EmptyApplicationSessionTimeoutMinutes
        .PARAMETER EmptyApplicationSessionLogoffType
            provide EmptyApplicationSessionLogoffType
        .PARAMETER ConsecutiveSessionAllocationTime
            provide ConsecutiveSessionAllocationTime , default is 10 Seconds
        .PARAMETER VMMaintenancePolicy 
        .PARAMETER VMMaintenanceType
        .PARAMETER VMMaintenanceRecurrence
        .PARAMETER VMMaintenanceRecurrenceDay
        .PARAMETER VMMaintenanceTimezone
        .PARAMETER VMMaintenanceScheduledHour
        .PARAMETER VMMaintenanceQuiescingVMs
        .PARAMETER VMMaintenanceAction
        .PARAMETER JsonFilePath
            Provide the path to JSON file
        .EXAMPLE
            # PoolGroup creation by providing JSON file

                Set-HCSPoolGroup -JsonFilePath "C:/temp/update-poolgroup-01.json" -Verbose

            # PoolGroup Creation with Mandatory parameters

                Set-HCSPoolGroup -Name P02 -PoolGroupType DESKTOP -PoolType FLOATING -PoolId 675040dxxx645774xxe -PowerManagementType NonOccupancy -AlwaysPoweredOnVMPercent 10 -LogoffDisconnectedSessions AFTER -OrgId f9b98412-658b-45db-a06b-000000000000 -Verbose

            # using in pipleline , select Object is mandatory since Get-HCSPoolGroup output json not having poolGroupId paramter rather it has Id , hence we need to explicitly provide
                Get-HCSPoolGroup -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId 666a66a9fa7cdf1fbf6618be|Select-Object @{Name="PoolGroupId";E={$_.Id}},OrgId | Set-HCSPoolGroup -PowerManagementType NonOccupancy -AlwaysPoweredOnVMPercent 10

    #>
    
    param(

        [Parameter(Mandatory = $false, Position = 0, ParameterSetName = 'JsonInput')]
        [ValidateNotNullOrEmpty()]
        [String]$JsonFilePath,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$PoolGroupId,

        [Parameter(Mandatory = $false)]
        [string]$PoolGroupName,

        [Parameter(Mandatory = $false)]
        [string]$DisplayName,
        [string]$Description,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$OrgId,

        [bool]$EnableSSO,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Occupancy', 'NonOccupancy')]
        [string]$PowerManagementType,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Performence', 'Balanced', 'Cost')]
        [string]$PowerManagementMode = "Balanced",

        [Parameter(Mandatory = $false)]
        [int]$AlwaysPoweredOnVMPercent,

        [Parameter(Mandatory = $false)]
        [ValidateSet('IMMEDIATELY', 'NEVER', 'AFTER')]
        [string]$LogoffDisconnectedSessions,

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$AutomaticLogoffMinutes = 120,

        [Parameter(Mandatory = $false)]
        [int]$MaximumSessionLifetime,

        [Parameter(Mandatory = $false)]
        [int]$IdleSessionTimeout,

        [Parameter(Mandatory = $false)]
        [ValidateRange(0, [int]::MaxValue)]
        [int]$EmptyApplicationSessionTimeoutMinutes = 60,

        [Parameter(Mandatory = $false)]
        [ValidateSet('LOGOFF', 'DISCONNECT')]
        [string]$EmptyApplicationSessionLogoffType,
        

        [Parameter(Mandatory = $false)]
        [int]$ConsecutiveSessionAllocationTime,

        [bool]$ShowMachineName,

        [ValidateSet('HORIZON_CLIENT', 'BROWSER')]
        [string]$PreferredClientType ,

        [ValidateSet('ALL_SITES', 'ONE_SITE')]
        [string]$Scope,

        [ValidateSet('NEAREST_SITE', 'HOME_SITE')]
        [string]$connectionAffinity,

        [Parameter(Mandatory = $false)]
        [int]$PowerOffProtectMins,

        [Parameter(Mandatory = $false)]
        [Boolean]$DirectConnect,

        [Parameter(Mandatory = $false)]
        [Boolean]$VMMaintenancePolicy,

        [ValidateSet('SCHEDULED', 'SESSION')]
        [string]$VMMaintenanceType = "SCHEDULED",

        [ValidateSet('WEEKLY', 'DAILY')]
        [string]$VMMaintenanceRecurrence = "WEEKLY",

        [ValidateSet('Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday')]
        [string]$VMMaintenanceRecurrenceDay = "Sunday",

        [string]$VMMaintenanceTimezone = "UTC",

        [ValidateRange(1, 24)]
        [int]$VMMaintenanceScheduledHour = "0",

        [int]$VMMaintenanceQuiescingVMs = "1",

        [ValidateSet('RESTART', 'REBUILD')]
        [string]$VMMaintenanceAction = "RESTART"

    )
    process {

        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "$tokenExpiry"
        if ((Get-Date).AddMinutes(5) -lt $tokenExpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        # If OrgId not provided, try to extract from token context_name
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) {
                Write-Verbose "Using orgId from token context: $tokenOrg"
                $OrgId = $tokenOrg
                Write-Verbose "OrgId set to: $OrgId"
            }
        }
        elseif ($OrgId) {
            Write-Verbose "Using provided OrgId: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }


        try {
            if ($JsonFilePath) {
                # Check if the JSON file exists
                if (-not (Test-Path -Path $JsonFilePath)) {
                    Throw "The specified JSON file '$JsonFilePath' does not exist."
                }
                # Read and parse the JSON file
                $jsonPayload = Get-Content -Path $JsonFilePath -Raw | ConvertFrom-Json
                # Convert the JSON object back to a string for the payload
                $payloadJson = $jsonPayload | ConvertTo-Json -Depth 10
                Write-Verbose "JsonInput provided is - $payloadJson"
            }
            else {
                # Retrive poolGroup Details 
                $poolGroupData = Get-HCSPoolGroup -OrgId $OrgId -PoolGroupId $PoolGroupId
                Write-Verbose "PoolGroup Details - $poolGroupData"

                # Get the Pool Type
                $PoolType = $poolGroupData.templateType

                if ($EmptyApplicationSessionLogoffType -eq "LOGOFF") { $AppSessionLogoffType = $null }
                if ($EmptyApplicationSessionLogoffType -eq "DISCONNECT") { $AppSessionLogoffType = "DISCONNECT" }

                # Check if Mandatory parameters are provided
                if (-not ($PSBoundParameters.ContainsKey('OrgId') -and $PSBoundParameters.ContainsKey('PoolGroupId'))) {
                    Write-Host -ForegroundColor Red "Set-HCSPoolGroup: Mandatory parameters missing - please check if one of OrgId,PoolGroupId is missing"
                    return
                }

                #Check Provided timezone is valid
                function Set-TimeZone {
                    [CmdletBinding()]
                    Param(
                        [Parameter(Mandatory = $true, HelpMessage = "Enter a valid IANA time zone like 'Asia/Kolkata' or 'UTC'.")]
                        [ValidateScript({
                                try {
                                    # Validate using TimeZoneConverter module
                                    $null = [TimeZoneConverter.TZConvert]::GetTimeZoneInfo($_)
                                    return $true
                                }
                                catch {
                                    retun "InValid"
                                }
                            })]
                        [string]$TimeZone
                    )
                
                    return "Valid"
                }

                # Initialize common payload Hash
                $commonPayload = @{}

                # Handle Power Policy
                if ($PSBoundParameters.ContainsKey('PowerManagementType')) {
                    $powerPolicyData = $poolGroupData.powerPolicy
                    Write-Verbose "Existing Power Policy details - $powerPolicyData"
                    try {
                        # AlwaysPoweredOnVMPercent is mandatory for DEDICATED when updating PowerManagementType, but optional for FLOATING/MULTI_SESSION
                        if ($PoolType -eq "DEDICATED" -and !$PSBoundParameters.ContainsKey('AlwaysPoweredOnVMPercent')) {
                            Write-Host -ForegroundColor Red "AlwaysPoweredOnVMPercent is a mandatory parameter for DEDICATED pool types"
                            return
                        }
                        
                        if ($PowerManagementType -eq "Occupancy") {
                            if (!$PSBoundParameters.ContainsKey('PowerManagementMode')) {
                                Write-Host -ForegroundColor Red "Add the PowerManagementMode parameter as the PowerManagementType setting is configured to Occupancy"
                                return
                            }
                            if (!$PSBoundParameters.ContainsKey('AlwaysPoweredOnVMPercent')) {
                                Write-Host -ForegroundColor Red "Add the AlwaysPoweredOnVMPercent parameter as the PowerManagementType setting is configured to Occupancy"
                                return
                            }
                        }
                        if ($PowerManagementType -eq "NonOccupancy") {
                            if ($PSBoundParameters.ContainsKey('PowerManagementMode')) {
                                Write-Host -ForegroundColor Red "Given that the PowerManagementType is NonOccupancy, there is no requirement for the PowerManagementMode to be utilized."
                                return
                            }
                            if ($PoolType -eq "DEDICATED" -and !$PSBoundParameters.ContainsKey('AlwaysPoweredOnVMPercent')) {
                                Write-Host -ForegroundColor Red "Add the AlwaysPoweredOnVMPercent parameter as the PowerManagementType setting is configured to NoOccupancy (required for DEDICATED pools)"
                                return
                            }
                        }
                        
                        # Validate PowerManagementMode is only used with FLOATING and MULTI_SESSION
                        if ($PSBoundParameters.ContainsKey('PowerManagementMode') -and $PoolType -eq "DEDICATED") {
                            Write-Host -ForegroundColor Red "PowerManagementMode is not supported for DEDICATED pool types. It is only applicable to FLOATING and MULTI_SESSION pool groups."
                            return
                        }
                    }
                    catch {
                        Write-Host -ForegroundColor Red "Error validating PoolId: $_"
                        return
                    }
                    # Prepare JSON payload
                    $presetMode = switch ($PowerManagementMode) {
                        "Performence" { "OPTIMIZED_FOR_PERFORMANCE" }
                        "Balanced" { "BALANCED" }
                        "Cost" { "OPTIMIZED_FOR_COST" }
                        default { "OPTIMIZED_FOR_COST" }
                    }

                    if ($PSBoundParameters.ContainsKey('PowerOffProtectMins')) {
                        $PowerOffProtectValue = $PowerOffProtectMins
                    }
                    else {
                        $PowerOffProtectValue = $powerPolicyData.powerOffProtectTimeMins
                    }
                
                    $powerPolicyHash = if ($PowerManagementType -eq "Occupancy") {
                        @{
                            enabled                 = $true
                            min                     = $AlwaysPoweredOnVMPercent
                            minUnit                 = "PERCENTAGE"
                            powerOffProtectTimeMins = $PowerOffProtectValue
                            occupancyPresetMode     = $presetMode
                            powerSchedules          = @()
                        }
                    }
                    else {
                        @{
                            enabled                 = $true
                            min                     = $AlwaysPoweredOnVMPercent
                            minUnit                 = "PERCENTAGE"
                            powerOffProtectTimeMins = $PowerOffProtectValue
                            powerSchedules          = @()
                        }
                    }
                    # PowerPolicy Payload
                    $commonPayload.powerPolicy = $powerPolicyHash
                }
                
                $SessionLBSettings = $poolGroupData.agentCustomization.sessionLoadBalancingSettings
                Write-Verbose "sessionLoadBalancingSettings - $SessionLBSettings"

                # Handle LogoffDisconnectedSessions & AutomaticLogoffMinutes Update
                if ($PSBoundParameters.ContainsKey('LogoffDisconnectedSessions') -and $PSBoundParameters.ContainsKey('AutomaticLogoffMinutes')) {
                    $emptySessionTimeoutMins = $poolGroupData.agentCustomization.emptySessionTimeoutMins
                    $IdleSessionTimeout = $poolGroupData.agentCustomization.idleTimeoutMins
                    $logoffTimer = switch ($LogoffDisconnectedSessions) {
                        "NEVER" { 0 }
                        "IMMEDIATELY" { -1 }
                        "AFTER" { $AutomaticLogoffMinutes }
                        default { 0 }
                    }
                    $agentCustomizationHash = switch ($PoolType) {
                        "MULTI_SESSION" {
                            @{
                                disconnectSessionTimeoutMins = $logoffTimer
                                idleTimeoutMins              = $IdleSessionTimeout
                                emptySessionTimeoutMins      = $emptySessionTimeoutMins
                                emptySessionLogoffType       = $null
                                sessionLoadBalancingSettings = @{
                                    LBCPUTHRESHOLD              = $SessionLBSettings.LBCPUTHRESHOLD
                                    LBDISKQUEUELENTHRESHOLD     = $SessionLBSettings.LBDISKQUEUELENTHRESHOLD
                                    LBDISKREADLATENCYTHRESHOLD  = $SessionLBSettings.LBDISKREADLATENCYTHRESHOLD
                                    LBDISKWRITELATENCYTHRESHOLD = $SessionLBSettings.LBDISKWRITELATENCYTHRESHOLD
                                    LBMEMTHRESHOLD              = $SessionLBSettings.LBMEMTHRESHOLD
                                    loadIndexThresholdPercent   = $SessionLBSettings.loadIndexThresholdPercent
                                }
                            }
                        }
                        default {   
                            @{
                                disconnectSessionTimeoutMins = $logoffTimer
                                idleTimeoutMins              = $IdleSessionTimeout
                            }
                        }
                    }
                    # Payload
                    $commonPayload.agentCustomization = $agentCustomizationHash
                }
                elseif ($PSBoundParameters.ContainsKey('LogoffDisconnectedSessions') -and !$PSBoundParameters.ContainsKey('AutomaticLogoffMinutes')) {
                    $emptySessionTimeoutMins = $poolGroupData.agentCustomization.emptySessionTimeoutMins
                    $IdleSessionTimeout = $poolGroupData.agentCustomization.idleTimeoutMins
                    $logoffTimer = switch ($LogoffDisconnectedSessions) {
                        "NEVER" { 0 }
                        "IMMEDIATELY" { -1 }
                        "AFTER" { $AutomaticLogoffMinutes }
                        default { 0 }
                    }
                    $agentCustomizationHash = switch ($PoolType) {
                        "MULTI_SESSION" {
                            @{
                                disconnectSessionTimeoutMins = $logoffTimer
                                idleTimeoutMins              = $IdleSessionTimeout
                                emptySessionTimeoutMins      = $emptySessionTimeoutMins
                                emptySessionLogoffType       = $AppSessionLogoffType
                                sessionLoadBalancingSettings = @{
                                    LBCPUTHRESHOLD              = $SessionLBSettings.LBCPUTHRESHOLD
                                    LBDISKQUEUELENTHRESHOLD     = $SessionLBSettings.LBDISKQUEUELENTHRESHOLD
                                    LBDISKREADLATENCYTHRESHOLD  = $SessionLBSettings.LBDISKREADLATENCYTHRESHOLD
                                    LBDISKWRITELATENCYTHRESHOLD = $SessionLBSettings.LBDISKWRITELATENCYTHRESHOLD
                                    LBMEMTHRESHOLD              = $SessionLBSettings.LBMEMTHRESHOLD
                                    loadIndexThresholdPercent   = $SessionLBSettings.loadIndexThresholdPercent
                                }
                            }
                        }
                        default {   
                            @{
                                disconnectSessionTimeoutMins = $logoffTimer
                                idleTimeoutMins              = $IdleSessionTimeout
                            }
                        }
                    }
                    # Payload
                    $commonPayload.agentCustomization = $agentCustomizationHash
                }
                elseif (!$PSBoundParameters.ContainsKey('LogoffDisconnectedSessions') -and $PSBoundParameters.ContainsKey('AutomaticLogoffMinutes')) {
                    Write-Host -ForegroundColor RED "LogoffDisconnectedSessions is a mandatory parameter while AutomaticLogoffMinutes is specified"
                }

                # Handle Empty application session timeout
                if ($PSBoundParameters.ContainsKey('EmptyApplicationSessionTimeoutMinutes') -and $PSBoundParameters.ContainsKey('EmptyApplicationSessionLogoffType') ) {
                    if ($EmptyApplicationSessionTimeoutMinutes -eq 0) {
                        $emptySessionTimeoutMins = 0
                        $AppSessionLogoffType = $null
                    }
                    else {
                        $emptySessionTimeoutMins = $EmptyApplicationSessionTimeoutMinutes
                    }
                    $logoffTimer = $poolGroupData.agentCustomization.disconnectSessionTimeoutMins
                    $IdleSessionTimeout = $poolGroupData.agentCustomization.idleTimeoutMins
                    $agentCustomizationHash = switch ($PoolType) {
                        "MULTI_SESSION" {
                            @{
                                disconnectSessionTimeoutMins = $logoffTimer
                                idleTimeoutMins              = $IdleSessionTimeout
                                emptySessionTimeoutMins      = $emptySessionTimeoutMins
                                emptySessionLogoffType       = $AppSessionLogoffType
                                sessionLoadBalancingSettings = @{
                                    LBCPUTHRESHOLD              = $SessionLBSettings.LBCPUTHRESHOLD
                                    LBDISKQUEUELENTHRESHOLD     = $SessionLBSettings.LBDISKQUEUELENTHRESHOLD
                                    LBDISKREADLATENCYTHRESHOLD  = $SessionLBSettings.LBDISKREADLATENCYTHRESHOLD
                                    LBDISKWRITELATENCYTHRESHOLD = $SessionLBSettings.LBDISKWRITELATENCYTHRESHOLD
                                    LBMEMTHRESHOLD              = $SessionLBSettings.LBMEMTHRESHOLD
                                    loadIndexThresholdPercent   = $SessionLBSettings.loadIndexThresholdPercent
                                }
                            }
                        }
                        default {   
                            @{
                                disconnectSessionTimeoutMins = $logoffTimer
                                idleTimeoutMins              = $IdleSessionTimeout
                            }
                        }
                    }
                    # Payload
                    $commonPayload.agentCustomization = $agentCustomizationHash
                }
                elseif (!$PSBoundParameters.ContainsKey('EmptyApplicationSessionTimeoutMinutes') -and $PSBoundParameters.ContainsKey('EmptyApplicationSessionLogoffType') ) {
                    Write-Host -ForegroundColor RED "EmptyApplicationSessionTimeoutMinutes is a mandatory parameter while EmptyApplicationSessionLogoffType is specified"
                }
                elseif ($PSBoundParameters.ContainsKey('EmptyApplicationSessionTimeoutMinutes') -and !$PSBoundParameters.ContainsKey('EmptyApplicationSessionLogoffType') ) {
                    Write-Host -ForegroundColor RED "EmptyApplicationSessionLogoffType is a mandatory parameter while EmptyApplicationSessionTimeoutMinutes is specified"
                }
                
                # Handle MaximumSessionLifetime update
                if ($PSBoundParameters.ContainsKey('MaximumSessionLifetime')) {
                    $sessionLifeTimeHash = @{
                        maxSessionLifeTime = $MaximumSessionLifetime
                    }
                    # Payload
                    $commonPayload.startSessionSettings = $sessionLifeTimeHash
                }

                # Handle SSO Enable / Disable
                if ($PSBoundParameters.ContainsKey('EnableSSO')) {
                    # payload
                    $commonPayload.enableSSO = $EnableSSO
                }

                # Handle PoolGroupName update
                if ($PSBoundParameters.ContainsKey('PoolGroupName')) {
                    # payload
                    $commonPayload.name = $PoolGroupName
                }

                # Handle PoolGroup DisplayName Update
                if ($PSBoundParameters.ContainsKey('DisplayName')) {
                    # payload
                    $commonPayload.displayName = $DisplayName
                }

                # Handle PoolGroup Description update
                if ($PSBoundParameters.ContainsKey('Description')) {
                    # payload
                    $commonPayload.description = $Description
                }

                # Handle Direct Connect update
                if ($PSBoundParameters.ContainsKey('DirectConnect')) {
                    # payload
                    $commonPayload.directConnect = $directConnect
                }

                # Handle ConnectionAffinity update
                if ($PSBoundParameters.ContainsKey('connectionAffinity')) {
                    # payload
                    $commonPayload.connectionAffinity = $connectionAffinity
                }

                # Handle PrefferedClient type update with Broweser / Horizon Client
                if ($PSBoundParameters.ContainsKey('PreferredClientType')) {
                    # payload
                    $commonPayload.preferredClientType = $PreferredClientType
                }

                # Handle the Site Scope
                if ($PSBoundParameters.ContainsKey('Scope')) {
                    # payload
                    $commonPayload.scope = $Scope
                }
                if ($PSBoundParameters.ContainsKey('$ConsecutiveSessionAllocationTime')) {
                    $commonPayload.transientLoadThresholdSecs = $ConsecutiveSessionAllocationTime
                }

                # Handle Rolling Maintenance update
                if ($PoolType -eq 'MULTI_SESSION' -and $PSBoundParameters.ContainsKey('VMMaintenancePolicy')) {
                    # Get the VM Maintenace Policy
                    $MaintPolicy = $poolGroupData.vmMaintenancePolicy
                    Write-Verbose "VM Maintenance Policy - $MaintPolicy"
                    if ($null -eq $MaintPolicy -and $VMMaintenancePolicy -eq $false) {
                        Write-Host -ForegroundColor Yellow "vmMaintenancePolicy is not yet configured on the poolGroup"
                    }
                    elseif ($null -eq $MaintPolicy -and $VMMaintenancePolicy -eq $true) {
                        $MaintenanceRecurrenceDay = switch ($VMMaintenanceRecurrenceDay) {
                            "SUNDAY" { 1 }
                            "MONDAY" { 2 }
                            "TUESDAY" { 3 }
                            "WEDNESDAY" { 4 }
                            "THURSDAY" { 5 }
                            "FRIDAY" { 6 }
                            "SATURDAY" { 7 }
                            default { 1 }
                        }

                        $commonPayload.vmMaintenancePolicy = @{
                            enabled                 = $true ;
                            vmMaintenancePolicyType = $VMMaintenanceType ;
                            maxQuiescingVMs         = $VMMaintenanceQuiescingVMs ;
                            vmAction                = $VMMaintenanceAction ;
                            recurrenceType          = $MaintenanceRecurrenceDay ;
                            dayOfWeek               = $VMMaintenanceRecurrenceDay ;
                            hourOfDay               = $VMMaintenanceScheduledHour ;
                            timeZone                = $VMMaintenanceTimezone ;
                            numOfSessionsPerVM      = $null
                        }
                    }
                    $MaintPolicyStatus = $poolGroupData.vmMaintenancePolicy.enabled
                    Write-Verbose "vmMaintenancePolicy Status - $MaintPolicyStatus"

                    if ($MaintPolicyStatus -eq $false -and $VMMaintenancePolicy -eq $false) {
                        Write-Host -ForegroundColor Yellow "VM Maintenace Policy is already Disabled"
                    }
                    elseif ($MaintPolicyStatus -eq $true -and $VMMaintenancePolicy -eq $false) {
                        $commonPayload.vmMaintenancePolicy = @{
                            enabled                 = $false ;
                            vmMaintenancePolicyType = $MaintPolicy.vmMaintenancePolicyType ;
                            maxQuiescingVMs         = $MaintPolicy.maxQuiescingVMs ;
                            vmAction                = $MaintPolicy.vmAction ;
                            recurrenceType          = $MaintPolicy.recurrenceType ;
                            dayOfWeek               = $MaintPolicy.dayOfWeek ;
                            hourOfDay               = $MaintPolicy.hourOfDay ;
                            timeZone                = $MaintPolicy.timeZone ;
                            numOfSessionsPerVM      = $null
                        }
                    }
                    elseif ($MaintPolicyStatus -eq $false -and $VMMaintenancePolicy -eq $true) {
                        $commonPayload.vmMaintenancePolicy = @{
                            enabled                 = $true ;
                            vmMaintenancePolicyType = $MaintPolicy.vmMaintenancePolicyType ;
                            maxQuiescingVMs         = $MaintPolicy.maxQuiescingVMs ;
                            vmAction                = $MaintPolicy.vmAction ;
                            recurrenceType          = $MaintPolicy.recurrenceType ;
                            dayOfWeek               = $MaintPolicy.dayOfWeek ;
                            hourOfDay               = $MaintPolicy.hourOfDay ;
                            timeZone                = $MaintPolicy.timeZone ;
                            numOfSessionsPerVM      = $null
                        }
                    }
                    elseif ($MaintPolicyStatus -eq $true -and $VMMaintenancePolicy -eq $true) {
                        Write-Host -ForegroundColor Yellow "VM Maintenace Policy is already Enabled"
                    }
                }

                # Handle ShowMachineName update for Dedicated pools only
                if ($PoolType -eq 'DEDICATED' -and $PSBoundParameters.ContainsKey('ShowMachineName')) {
                    $commonPayload.showAssignedMachineName = $ShowMachineName
                }

                $payloadJson = $commonPayload | ConvertTo-Json -Depth 10
                Write-Verbose "Final Payload JSON: $payloadJson"

                # Trigger API call with above constructed payload based on selection
                try {
                    $urlPoolGroup = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools/$PoolGroupId" + "?" + "org_id=$OrgId&delete=false"
                    Write-Verbose "(Invoke-RestMethod -Uri $urlPoolGroup -Method PATCH -Headers $headers -Body $payloadJson -ErrorAction Stop)"
                    $dataPatchPoolGroup = Invoke-RestMethod -Uri $urlPoolGroup -Method PATCH -Headers $headers -Body $payloadJson -ErrorAction Stop
                    return $dataPatchPoolGroup
                }
                catch {
                    Write-Host -ForegroundColor Red -BackgroundColor Black "Set-HCSPoolGroup: Pool Group Creation Request for $PoolGroupName failed"
                    Write-Host -ForegroundColor Red ($_ | Out-String)
                    return
                }
            }
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "Set-HCSPoolGroup: PoolGroup Creation Request for $Name failed for JsonInput generation"
            Write-Host -ForegroundColor Red ($_ | Out-String)
            return
        }

    }
    
}

function New-HCSPoolGroup {
    <#  
        .SYNOPSIS  
            Creates a New PoolGroup with provided parameters in next-gen Org  
        .DESCRIPTION  
            Creates a New PoolGroup with provided parameters in next-gen Org    
            If a JSON payload exists, there is no need to pass any parameters, as the cmdlet will read the information from the JSON file and create the pool accordingly.
            However, if the JSON parameters are not provided, you must pass the following mandatory parameters:
                rgId,Name,PoolGroupType,PoolType,PoolId,PowerManagementType,PowerManagementMode,AlwaysPoweredOnVMPercent,LogoffDisconnectedSessions
        .PARAMETER OrgId  
            The long OrgId for the organization. Please copy and input the OrgId into this parameter.  
        .PARAMETER Name
            Name of the PoolGroup.
        .PARAMETER PoolGroupType
            Provide the PoolGroupType - allowed values are 'DESKTOP', 'APPLICATION', 'DESKTOP_APPLICATION'
        .PARAMETER PoolType
            Provide the poolType - allowed values are 'FLOATING', 'DEDICATED', 'MULTI_SESSION'
        .PARAMETER PoolId
            Provide the poolID of the pool to be associated with this poolGroup
        .PARAMETER DisplayName
            DisplayName of the PoolGroup , Name & displayname can be different
        .PARAMETER Description
            It's an optional parameter . provide a description for the pool if necessary 
        .PARAMETER edgeDeploymentId
            Provide the edgeDeploymentId
            Get-HCSEdge cmdlet will be useful to get this information 
        .PARAMETER edgeDeploymentName
            Provide the edgeDeploymentName of the  edgeDeploymentId
        .PARAMETER DataCenterId
            Provide the datacenter ID - it's an optional parameter since we will get this info from the pool id parameter
        .PARAMETER EnableSSO
            Optional paramter - The Boolean value defaults to $true , if SSO not required on the specific poolgroup set it as $false
        .PARAMETER PowerManagementType
            Provide the PowerManagementType - allowed values are 'Occupancy', 'NonOccupancy'.
        .PARAMETER PowerManagementMode
            Provide the PowerManagementMode - allowed values are 'Performence', 'Balanced', 'Cost'.
            Performence - Optimized for Performence , Cost - Optimized for Cost and Balanced.
        .PARAMETER AlwaysPoweredOnVMPercent
            Provide the a value so that AlwaysPoweredOnVMPercent vm's will be always poweredON
        .PARAMETER PowerProtect
            Optional paramter - Provide the PowerProtect values - Maximum allowed value is 60 mins
            Default value is set to 30 mins.
        .PARAMETER PreferredClientType
            Optional paramter - Provide the PreferredClientType, allowed values are 'HORIZON_CLIENT', 'BROWSER'
            Default value is set to 'HORIZON_CLIENT'
        .PARAMETER SupportedDisplayProtocols
            Optional paramter and defaut to BLAST
        .PARAMETER Scope
            Optional paramter - Provide the Scope , allowed values are 'ALL_SITES', 'ONE_SITE'
            Default value is set to 'ALL_SITES'
        .PARAMETER connectionAffinity
            Optional paramter - Provide the connectionAffinity fro user logins . allowed values are 'NEAREST_SITE', 'HOME_SITE'
            Default value is set to 'NEAREST_SITE'
        .PARAMETER directConnect
            Optional paramter, The Boolean value defaults to $false. Set it to $true if UAG needs to be bypassed
        .PARAMETER ShowMachineName
            Optional paramter,The Boolean value defaults to $false. Set it to $true if Dedicated desktop name to be shown for user
            Applicable for Dedicated poolgroups
        .PARAMETER IdleSessionTimeout
            Optional paramter,Provide IdleSessionTimeout for the poolgroup
            Default value is set to '10080'
        .PARAMETER LogoffDisconnectedSessions
            Provide LogoffDisconnectedSessions, allowed values are 'IMMEDIATELY', 'NEVER', 'AFTER'
            If the parameter set to AFTER then "AutomaticLogoffMinutes" needs to be set
        .PARAMETER AutomaticLogoffMinutes
            Optional paramter,Provide AutomaticLogoffMinutes for the poolgroup
            Default value is set to '120'
        .PARAMETER MaximumSessionLifetime
            Optional paramter,Provide MaximumSessionLifetime for the poolgroup
            Default value is set to '10080'
        .PARAMETER JsonFilePath
            Provide the path to JSON file
        .EXAMPLE
            # PoolGroup creation by providing JSON file

                New-HCSPoolGroup -JsonFilePath "C:/temp/new-poolgroup-01.json" -Verbose

            # PoolGroup Creation with Mandatory parameters

                New-HCSPoolGroup -Name P02 -PoolGroupType DESKTOP -PoolType FLOATING -PoolId 675040dxxx645774xxe -PowerManagementType NonOccupancy -AlwaysPoweredOnVMPercent 10 -LogoffDisconnectedSessions AFTER -OrgId f9b98412-658b-45db-a06b-000000000000 -Verbose

    #>
    param(

        [Parameter(Mandatory = $false, Position = 0, ParameterSetName = 'JsonInput')]
        [ValidateNotNullOrEmpty()]
        [String]$JsonFilePath,

        [Parameter(Mandatory = $false)]
        [string]$PoolId,

        [Parameter(Mandatory = $false)]
        [ValidateSet('FLOATING', 'DEDICATED', 'MULTI_SESSION')]
        [string]$PoolType,

        [Parameter(Mandatory = $false)]
        [ValidateSet('DESKTOP', 'APPLICATION', 'DESKTOP_APPLICATION')]
        [string]$PoolGroupType,

        [Parameter(Mandatory = $false)]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [string]$DisplayName = "",

        [string]$edgeDeploymentId,
        [string]$edgeDeploymentName,
        [string]$DataCenterId,
        
        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [bool]$EnableSSO = $true,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Occupancy', 'NonOccupancy')]
        [string]$PowerManagementType,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Performence', 'Balanced', 'Cost')]
        [string]$PowerManagementMode = "Balanced",

        [Parameter(Mandatory = $false)]
        [int]$AlwaysPoweredOnVMPercent,

        [Parameter(Mandatory = $false)]
        [ValidateSet('IMMEDIATELY', 'NEVER', 'AFTER')]
        [string]$LogoffDisconnectedSessions,

        [Parameter(Mandatory = $false)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$AutomaticLogoffMinutes = 120,

        [Parameter(Mandatory = $false)]
        [int]$MaximumSessionLifetime = 10080,

        [Parameter(Mandatory = $false)]
        [int]$IdleSessionTimeout = 10080,

        [bool]$ShowMachineName = $false,

        [Parameter(Mandatory = $false)]
        [ValidateSet('BLAST')]
        [string]$SupportedDisplayProtocols = "BLAST",

        [ValidateSet('HORIZON_CLIENT', 'BROWSER')]
        [string]$PreferredClientType = "HORIZON_CLIENT",

        [ValidateSet('ALL_SITES', 'ONE_SITE')]
        [string]$Scope = "ALL_SITES",

        [ValidateSet('NEAREST_SITE', 'HOME_SITE')]
        [string]$connectionAffinity = "NEAREST_SITE",

        [int]$PowerProtect = 30,

        [Boolean]$directConnect = $false
    )

    Process {
        $headers = @{
            'Authorization' = "Bearer $env:HCSAccessToken"
            'content-type'  = "application/json"
            'Accept'        = "application/json"
        }

        # Check token validity
        $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose "$tokenExpiry"
        if ((Get-Date).AddMinutes(5) -lt $tokenExpiry) {
            Write-Verbose "Token is valid"
        }
        else {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }

        # If OrgId not provided, try to extract from token context_name
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) {
                Write-Verbose "Using orgId from token context: $tokenOrg"
                $OrgId = $tokenOrg
                Write-Verbose "OrgId set to: $OrgId"
            }
        }
        elseif ($OrgId) {
            Write-Verbose "Using provided OrgId: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }


        try {
            if ($JsonFilePath) {
                # Check if the JSON file exists
                if (-not (Test-Path -Path $JsonFilePath)) {
                    Throw "The specified JSON file '$JsonFilePath' does not exist."
                }
                # Read and parse the JSON file
                $jsonPayload = Get-Content -Path $JsonFilePath -Raw | ConvertFrom-Json
                # Convert the JSON object back to a string for the payload
                $payloadJson = $jsonPayload | ConvertTo-Json -Depth 10
                Write-Verbose "JsonInput provided is - $payloadJson"
            }
            else {
                # Check if Mandatory parameters are provided (AlwaysPoweredOnVMPercent is pool-type-specific)
                if (-not ($PSBoundParameters.ContainsKey('OrgId') -and $PSBoundParameters.ContainsKey('Name') -and $PSBoundParameters.ContainsKey('PoolGroupType') -and $PSBoundParameters.ContainsKey('PoolType') -and $PSBoundParameters.ContainsKey('PoolId') -and $PSBoundParameters.ContainsKey('PowerManagementType') -and $PSBoundParameters.ContainsKey('LogoffDisconnectedSessions'))) {
                    Write-Host -ForegroundColor Red "New-HCSPoolGroup: Mandatory parameters missing - please check if one of OrgId,Name,PoolGroupType,PoolType,PoolId,PowerManagementType,LogoffDisconnectedSessions is missing"
                    return
                }

                # Validation for poolId , PoolType and etc
                try {
                    $validatePoolId = Get-HCSPool -OrgId $OrgId -PoolId $PoolId
                    Write-Verbose "Pool details for provided $PoolId"
                    Write-Verbose "$validatePoolId"
                    if ($PoolId -ne $validatePoolId.id) {
                        Write-Host -ForegroundColor Red "Invalid PoolId: $PoolId"
                        return
                    }
                    if ($PoolType -ne $validatePoolId.templateType) {
                        Write-Host -ForegroundColor Red "Invalid PoolType for provided $PoolId"
                        return
                    }
                    # AlwaysPoweredOnVMPercent is mandatory for DEDICATED, but optional for FLOATING/MULTI_SESSION
                    if ($PoolType -eq "DEDICATED" -and !$PSBoundParameters.ContainsKey('AlwaysPoweredOnVMPercent')) {
                        Write-Host -ForegroundColor Red "AlwaysPoweredOnVMPercent is a mandatory parameter for DEDICATED pool types"
                        return
                    }
                    
                    if ($PowerManagementType -eq "Occupancy") {
                        if (!$PSBoundParameters.ContainsKey('PowerManagementMode')) {
                            Write-Host -ForegroundColor Red "Add the PowerManagementMode parameter as the PowerManagementType setting is configured to Occupancy"
                            return
                        }
                        if (!$PSBoundParameters.ContainsKey('AlwaysPoweredOnVMPercent')) {
                            Write-Host -ForegroundColor Red "Add the AlwaysPoweredOnVMPercent parameter as the PowerManagementType setting is configured to Occupancy"
                            return
                        }
                    }
                    if ($PowerManagementType -eq "NonOccupancy") {
                        if ($PSBoundParameters.ContainsKey('PowerManagementMode')) {
                            Write-Host -ForegroundColor Red "Given that the PowerManagementType is NonOccupancy, there is no requirement for the PowerManagementMode to be utilized."
                            return
                        }
                        if ($PoolType -eq "DEDICATED" -and !$PSBoundParameters.ContainsKey('AlwaysPoweredOnVMPercent')) {
                            Write-Host -ForegroundColor Red "Add the AlwaysPoweredOnVMPercent parameter as the PowerManagementType setting is configured to NonOccupancy (required for DEDICATED pools)"
                            return
                        }
                    }
                    
                    # Validate PowerManagementMode is only used with FLOATING and MULTI_SESSION
                    if ($PSBoundParameters.ContainsKey('PowerManagementMode') -and $PoolType -eq "DEDICATED") {
                        Write-Host -ForegroundColor Red "PowerManagementMode is not supported for DEDICATED pool types. It is only applicable to FLOATING and MULTI_SESSION pool groups."
                        return
                    }
                }
                catch {
                    Write-Host -ForegroundColor Red "Error validating PoolId: $_"
                    return
                }

                # Resolve edge deployment and data center information
                $edgeDeploymentId = if ($PSBoundParameters.ContainsKey('edgeDeploymentId')) {
                    $edgeDeploymentId
                }
                else {
                    $validatePoolId.edgeDeployment.id
                }
        
                $edgeDeploymentName = if ($PSBoundParameters.ContainsKey('edgeDeploymentName')) {
                    $edgeDeploymentName
                }
                else {
                    $validatePoolId.edgeDeployment.name
                }
        
                $DataCenterId = if ($PSBoundParameters.ContainsKey('DataCenterId')) {
                    $DataCenterId
                }
                else {
                    $validatePoolId.edgeDeployment.hdc.id
                }

                # Prepare JSON payload
                # hibernateSettings at template level
                $templateHibernateSettings = switch ($PoolType) {
                    "DEDICATED"     { @{ enabled = $false } }
                    "FLOATING"      { @{ enabled = $null } }
                    "MULTI_SESSION" { @{ enabled = $null } }
                    default         { @{ enabled = $null } }
                }

                $templateHash = @{
                    id                  = $PoolId
                    edgeDeploymentId    = $edgeDeploymentId
                    dataCenterId        = $DataCenterId
                    edgeDeployment      = @{ name = $edgeDeploymentName }
                    hibernateSettings   = $templateHibernateSettings
                }
                $protocolHash = @{
                    name            = $SupportedDisplayProtocols
                    defaultProtocol = $true
                }

                # Convert PowerManagementMode to API format
                $presetMode = switch ($PowerManagementMode) {
                    "Performence" { "OPTIMIZED_FOR_PERFORMANCE" }
                    "Balanced" { "BALANCED" }
                    "Cost" { "OPTIMIZED_FOR_COST" }
                    default { "OPTIMIZED_FOR_COST" }
                }

                $powerPolicyHash = switch ($PoolType) {
                    "DEDICATED" {
                        @{
                            enabled                 = $true
                            min                     = $AlwaysPoweredOnVMPercent
                            minUnit                 = "PERCENTAGE"
                            powerOffProtectTimeMins = $PowerProtect
                            powerSchedules          = @()
                        }
                    }
                    "FLOATING" {
                        @{
                            enabled                 = $true
                            min                     = $AlwaysPoweredOnVMPercent
                            minUnit                 = "PERCENTAGE"
                            occupancyPresetMode     = if ($PSBoundParameters.ContainsKey('PowerManagementMode')) { $presetMode } else { "OPTIMIZED_FOR_PERFORMANCE" }
                            powerOffProtectTimeMins = $PowerProtect
                            powerSchedules          = @()
                        }
                    }
                    "MULTI_SESSION" {
                        if ($PSBoundParameters.ContainsKey('PowerManagementType') -and $PowerManagementType -eq "Occupancy") {
                            @{
                                enabled                 = $true
                                min                     = $AlwaysPoweredOnVMPercent
                                minUnit                 = "PERCENTAGE"
                                occupancyPresetMode     = $presetMode
                                powerOffProtectTimeMins = $PowerProtect
                                powerSchedules          = @()
                            }
                        } else {
                            @{
                                enabled                 = $true
                                min                     = $AlwaysPoweredOnVMPercent
                                minUnit                 = "PERCENTAGE"
                                powerOffProtectTimeMins = $PowerProtect
                                powerSchedules          = @()
                            }
                        }
                    }
                    default {
                        @{
                            enabled                 = $true
                            min                     = $AlwaysPoweredOnVMPercent
                            minUnit                 = "PERCENTAGE"
                            powerOffProtectTimeMins = $PowerProtect
                            powerSchedules          = @()
                        }
                    }
                }

                $logoffTimer = switch ($LogoffDisconnectedSessions) {
                    "NEVER" { 0 }
                    "IMMEDIATELY" { -1 }
                    "AFTER" { $AutomaticLogoffMinutes }
                    default { 0 }
                }

                # Build agentCustomization based on pool type
                $agentCustomizationHash = switch ($PoolType) {
                    "MULTI_SESSION" {
                        @{
                            disconnectSessionTimeoutMins = $logoffTimer
                            idleTimeoutMins              = $IdleSessionTimeout
                            sessionLoadBalancingSettings = @{
                                LBCPUTHRESHOLD              = 90
                                LBDISKQUEUELENTHRESHOLD     = 0
                                LBDISKREADLATENCYTHRESHOLD  = 0
                                LBDISKWRITELATENCYTHRESHOLD = 0
                                LBMEMTHRESHOLD              = 90
                                loadIndexThresholdPercent   = 90
                            }
                        }
                    }
                    default {
                        @{
                            disconnectSessionTimeoutMins = $logoffTimer
                            idleTimeoutMins              = $IdleSessionTimeout
                        }
                    }
                }

                # Create session lifetime settings
                $sessionLifeTimeHash = @{
                    maxSessionLifeTime = $MaximumSessionLifetime
                }

                # Build common payload with pool-type-specific properties
                $commonPayload = @{
                    orgId                = $OrgId
                    name                 = $Name
                    displayName          = $DisplayName
                    type                 = $PoolGroupType
                    templateType         = $PoolType
                    applications         = @()
                    templates            = @($templateHash)
                    protocols            = @($protocolHash)
                    enableSSO            = $EnableSSO
                    preferredClientType  = $PreferredClientType
                    scope                = $Scope
                    connectionAffinity   = $connectionAffinity
                    powerPolicy          = $powerPolicyHash
                    agentCustomization   = $agentCustomizationHash
                    startSessionSettings = $sessionLifeTimeHash
                    directConnect        = $directConnect
                    enabledPoolFeatures  = @()
                }

                # Add pool-type-specific root-level hibernateSettings
                switch ($PoolType) {
                    "DEDICATED" {
                        $commonPayload.hibernateSettings = @{ disconnectSessionTimeoutMins = 0 }
                        $commonPayload.showAssignedMachineName = $ShowMachineName
                    }
                    "FLOATING" {
                        $commonPayload.hibernateSettings = $null
                    }
                    "MULTI_SESSION" {
                        $commonPayload.hibernateSettings = $null
                        $commonPayload.vmMaintenancePolicy = $null
                        $commonPayload.transientLoadThresholdSecs = 10
                    }
                }

                $payloadJson = $commonPayload | ConvertTo-Json -Depth 10
                Write-Verbose "Final Payload JSON: $payloadJson"
            
            }
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "New-HCSPoolGroup: PoolGroup Creation Request for $Name failed for JsonInput generation"
            Write-Host -ForegroundColor Red ($_ | Out-String)
            return
        }

        try {
            $urlpg = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools"
            Write-Verbose "Invoke-RestMethod -Uri $urlpg -Method POST -Headers $headers -Body $payloadJson"
            $dataCreatePoolGroup = Invoke-RestMethod -Uri $urlpg -Method POST -Headers $headers -Body $payloadJson -ErrorAction Stop

            Write-Host -ForegroundColor Green "New-HCSPoolGroup: PoolGroup '$Name' creation request submitted successfully"
            return $dataCreatePoolGroup
        }
        catch {
            Write-Host -ForegroundColor Red -BackgroundColor Black "New-HCSPoolGroup: PoolGroup Creation Request for $Name failed"
            
            # Try to extract detailed error from API response
            if ($_.ErrorDetails) {
                Write-Host -ForegroundColor Red "Error Details: $($_.ErrorDetails.Message)"
            }
            elseif ($_.Exception.Response) {
                $streamReader = [System.IO.StreamReader]::new($_.Exception.Response.GetResponseStream())
                $errorBody = $streamReader.ReadToEnd()
                $streamReader.Close()
                Write-Host -ForegroundColor Red "API Error: $errorBody"
            }
            else {
                Write-Host -ForegroundColor Red ($_ | Out-String)
            }
            return
        }
    }
}


# --- Apps related ---

function Get-HCSPublishedApps {
    <#
    .SYNOPSIS
        Retrieves All published app details  for a specific org
    .DESCRIPTION
        The Get-HCSPublishedApps cmdlet is utilized to retrieve information about the published apps created in next-gen with its configured properties. 
        Published Apps contains Installed Applications from Pool Groups , Manual Published Apps , AV delivered apps (Published Apps On Demand) and its details.
        When the Get-HCSPublishedApps cmdlet is used with OrgID, it will provide details on all the published apps created.
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .EXAMPLE
        Get-HCSPublishedApps -OrgId f9b98412-658b-45db-a06b-000000000000
    .EXAMPLE
        Get-HCSPublishedApps -OrgId f9b98412-658b-45db-a06b-000000000000 | select AppName,@{N="PoolGroupName";E={$_.poolName}}
    .EXAMPLE
        $appinfo=Get-HCSPublishedApps -OrgId f9b98412-658b-45db-a06b-000000000000
        $appinfo|Select AppName,@{N="AppPath";E={$_.applications.path}},@{N="AppVersion";E={$_.applications.version}},@{N="AppPublisher";E={$_.applications.publisher}},@{N="PoolGroup Name";E={$_.poolName}}
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId
    )
    
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
        'Content-Type'  = "application/json"
    }

    #check token validity
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currenttime = (Get-Date).AddMinutes(5)
    if ($currenttime -lt $tokenexpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        break
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }


    try {
        $urlapp = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools/apps" + "?" + "org_id=$OrgId&search=type%20%24in%20APPLICATION%2CDESKTOP_APPLICATION%20AND%20templateType%20%24in%20MULTI_SESSION&sort=desc&size=1000"
        $dataPublishedApp = Get-RetrieveByPage -url $urlapp -Method POST
        return $dataPublishedApp
    }
    catch {
        Write-Host -ForegroundColor Red  "Get-HCSPublishedApps: Unable to retrieve Published App details"
        $string_err = $_ | Out-String
        Write-Host $string_err
        Break
    }
}

function Get-HCSApplication {
    <#
    .SYNOPSIS
        Retrieves application details from the app catalog for one or more pools.
    .DESCRIPTION
        Gets the application information. This will be useful to find out whether the specified application exists or not in a Pool. If the application name is not specified, this will list all the applications in the specific Pool.
        By default, returns a flattened summary of key fields. Use -Detailed to get the full raw API response objects.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER PoolId
        One or more Pool IDs to query applications for. Accepts an array of pool ID strings.
    .PARAMETER Detailed
        When specified, returns the complete raw API response objects including all nested properties
        such as application icons, all pool details entries, and any additional metadata.
    .EXAMPLE
        Get-HCSApplication -PoolId "69a0fcf7601728eab36c0c79"
    .EXAMPLE
        Get-HCSApplication -PoolId "69a0fcf7601728eab36c0c79" -Detailed
    .EXAMPLE
        Get-HCSApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79"
    .EXAMPLE
        Get-HCSApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId @("69a0fcf7601728eab36c0c79", "anotherPoolId")
    .EXAMPLE
        Get-HCSApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79" | Format-Table -AutoSize
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String[]]$PoolId,

        [Parameter(Mandatory = $false)]
        [Switch]$Detailed
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Validate PoolIds
    $invalidPools = Confirm-HCSPoolId -PoolId $PoolId -OrgId $OrgId
    if ($invalidPools.Count -gt 0) {
        Write-Host -ForegroundColor Red "Get-HCSApplication: The following PoolId(s) are invalid or not found: $($invalidPools -join ', ')"
        Write-Host -ForegroundColor Yellow "Please verify the PoolId(s) and ensure they exist in OrgId: $OrgId"
        return
    }

    # Build request body
    $bodyObj = @{
        poolIds = $PoolId
        orgId   = $OrgId
    }
    $body = $bodyObj | ConvertTo-Json
    Write-Verbose "Request Body: $body"

    try {
        $baseUrl   = "https://cloud-sg.horizon.omnissa.com/app-catalog/v1/apps/queryByPools"
        $pageSize  = 1000
        $page      = 0
        $allApps   = [System.Collections.Generic.List[object]]::new()
        $isLast    = $false

        do {
            $url = $baseUrl + "?page=$page&size=$pageSize&sort=asc"
            Write-Verbose "Fetching page $page - URL: $url"

            $response = Invoke-RestMethod -Uri $url -Method POST -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
            Write-Verbose "Response received for page $page"
            Write-Verbose "$($response.totalPages) pages total, $($response.totalElements) elements total"
            Write-Verbose $response

            $totalElements = if ($response.PSObject.Properties.Name -contains "totalElements") { [int]$response.totalElements } else { 0 }
            $isLast        = if ($response.PSObject.Properties.Name -contains "last")          { [bool]$response.last }          else { $true }
            Write-Verbose "Page $page | Total elements: $totalElements | Last page: $isLast"

            if ($response.content) {
                $allApps.AddRange([object[]]$response.content)
            }

            $page++

        } while (-not $isLast)

        Write-Verbose "Total applications retrieved: $($allApps.Count)"

        if ($Detailed) {
            return $allApps
        }
        else {
            return $allApps | ForEach-Object {
                $detail = if ($_.applicationByPoolDetails) { $_.applicationByPoolDetails[0] } else { $null }
                [PSCustomObject]@{
                    Name               = $_.application.name
                    Publisher          = $_.application.publisher
                    ApplicationType    = $_.application.applicationType
                    ApplicationPath    = $detail.applicationPath
                    ApplicationVersion = $detail.applicationVersion
                    AcsId              = $detail.acsId
                    PoolId             = $detail.poolId
                }
            }
        }

    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSApplication: Unable to retrieve application details"
        $string_err = $_ | Out-String
        Write-Host $string_err
        return
    }
}

function Invoke-HCSApplicationScan {
    <#
    .SYNOPSIS
        Triggers an application scan for one or more pools.
    .DESCRIPTION
        The Invoke-HCSApplicationScan cmdlet triggers an application scan on the specified pool(s) 
        in the Omnissa Horizon app-management service. This discovers newly installed or removed 
        applications on the pool agents and updates the app catalog accordingly.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER PoolId
        One or more Pool IDs to scan. Accepts an array of pool ID strings.
    .PARAMETER Rescan
        When specified, forces a full rescan even if a previous scan result exists. Default: $false.
    .PARAMETER Retry
        When specified, retries a previously failed scan. Default: $false.
    .PARAMETER Detailed
        When specified, returns the full raw API response including orgId, location, rescanForPools,
        and complete error details per pool. Default returns a flat summary of key fields.
    .EXAMPLE
        Invoke-HCSApplicationScan -PoolId "69a0fcf7601728eab36c0c79"
    .EXAMPLE
        Invoke-HCSApplicationScan -PoolId "69a0fcf7601728eab36c0c79" -Detailed
    .EXAMPLE
        Invoke-HCSApplicationScan -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79"
    .EXAMPLE
        Invoke-HCSApplicationScan -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId @("69a0fcf7601728eab36c0c79", "anotherPoolId") -Rescan
    .EXAMPLE
        Invoke-HCSApplicationScan -PoolId "69a0fcf7601728eab36c0c79" -Retry
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String[]]$PoolId,

        [Parameter(Mandatory = $false)]
        [bool]$Rescan = $false,

        [Parameter(Mandatory = $false)]
        [bool]$Retry = $false,

        [Parameter(Mandatory = $false)]
        [Switch]$Detailed
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Build query parameters
    $rescanValue = if ($Rescan) { 'true' } else { 'false' }
    $retryValue  = if ($Retry)  { 'true' } else { 'false' }
    Write-Verbose "Rescan: $Rescan | Retry: $Retry"

    # Validate PoolIds
    $invalidPools = Confirm-HCSPoolId -PoolId $PoolId -OrgId $OrgId
    if ($invalidPools.Count -gt 0) {
        Write-Host -ForegroundColor Red "Invoke-HCSApplicationScan: The following PoolId(s) are invalid or not found: $($invalidPools -join ', ')"
        Write-Host -ForegroundColor Yellow "Please verify the PoolId(s) and ensure they exist in OrgId: $OrgId"
        return
    }

    # Build request body
    $bodyObj = @{
        orgId   = $OrgId
        poolIds = $PoolId
    }
    $body = $bodyObj | ConvertTo-Json
    Write-Verbose "Request Body: $body"

    try {
        $url = "https://cloud-sg.horizon.omnissa.com/app-management/v1/apps/scan?rescan=$rescanValue&retry=$retryValue"
        Write-Verbose "Scan URL: $url"

        $response = Invoke-RestMethod -Uri $url -Method POST -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
        Write-Verbose "Scan response received"
        Write-Verbose "Invoke-HCSApplicationScan: Scan triggered successfully for $($PoolId.Count) pool(s)"

        if ($Detailed) {
            return $response
        }
        else {
            return $response.poolAppScanResults | ForEach-Object {
                [PSCustomObject]@{
                    PoolId          = $_.poolId
                    Status          = $_.status
                    AppsCount       = $_.appsCount
                    VmName          = $_.vmName
                    LastScannedTime = $_.lastScannedTime
                    ErrorCount      = if ($_.errors) { $_.errors.Count } else { 0 }
                    ErrorCodes      = if ($_.errors) { ($_.errors | Select-Object -ExpandProperty code) -join ', ' } else { $null }
                }
            }
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Invoke-HCSApplicationScan: Unable to trigger application scan"
        $string_err = $_ | Out-String
        Write-Host $string_err
        return
    }
}

function Get-HCSApplicationScanStatus {
    <#
    .SYNOPSIS
        Gets the application scan status for one or more pools.
    .DESCRIPTION
        The Get-HCSApplicationScanStatus cmdlet retrieves the current application scan status
        for the specified pool(s) in the Omnissa Horizon app-management service.
        By default, returns a flat summary of key fields per pool.
        Use -Detailed to get the full raw API response.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER PoolId
        One or more Pool IDs to retrieve scan status for. Accepts an array of pool ID strings.
    .PARAMETER IncludeLastScanTime
        When set to $true, includes the last scan time in the response. Default: $true.
    .PARAMETER Detailed
        When specified, returns the full raw API response including location, scanValidityDays,
        failedPoolsForIcons, lastScannedTime and complete error details per pool.
    .EXAMPLE
        Get-HCSApplicationScanStatus -PoolId "69a0fcf7601728eab36c0c79"
    .EXAMPLE
        Get-HCSApplicationScanStatus -PoolId "69a0fcf7601728eab36c0c79" -Detailed
    .EXAMPLE
        Get-HCSApplicationScanStatus -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId "69a0fcf7601728eab36c0c79"
    .EXAMPLE
        Get-HCSApplicationScanStatus -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolId @("69a0fcf7601728eab36c0c79", "anotherPoolId")
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String[]]$PoolId,

        [Parameter(Mandatory = $false)]
        [bool]$IncludeLastScanTime = $true,

        [Parameter(Mandatory = $false)]
        [Switch]$Detailed
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Validate PoolIds
    $invalidPools = Confirm-HCSPoolId -PoolId $PoolId -OrgId $OrgId
    if ($invalidPools.Count -gt 0) {
        Write-Host -ForegroundColor Red "Get-HCSApplicationScanStatus: The following PoolId(s) are invalid or not found: $($invalidPools -join ', ')"
        Write-Host -ForegroundColor Yellow "Please verify the PoolId(s) and ensure they exist in OrgId: $OrgId"
        return
    }

    # Build request body
    $bodyObj = @{
        orgId               = $OrgId
        poolIds             = $PoolId
        includeLastScanTime = $IncludeLastScanTime
    }
    $body = $bodyObj | ConvertTo-Json
    Write-Verbose "Request Body: $body"

    try {
        $url = "https://cloud-sg.horizon.omnissa.com/app-management/v1/apps/scan/status"
        Write-Verbose "Status URL: $url"

        $response = Invoke-RestMethod -Uri $url -Method POST -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
        Write-Verbose "Scan status retrieved successfully"

        if ($Detailed) {
            return $response
        }
        else {
            return $response.poolAppScanResults | ForEach-Object {
                [PSCustomObject]@{
                    PoolId          = $_.poolId
                    Status          = $_.status
                    AppsCount       = $_.appsCount
                    VmName          = $_.vmName
                    LastScannedTime = $_.lastScannedTime
                    ErrorCount      = if ($_.errors) { $_.errors.Count } else { 0 }
                    ErrorCodes      = if ($_.errors) { ($_.errors | Select-Object -ExpandProperty code) -join ', ' } else { $null }
                }
            }
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSApplicationScanStatus: Unable to retrieve application scan status"
        $string_err = $_ | Out-String
        Write-Host $string_err
        return
    }
}

function New-HCSPreInstalledApplication {
    <#
    .SYNOPSIS
        Adds pre-installed applications from a source Pool to a Pool Group by Application ID.
    .DESCRIPTION
        The New-HCSPreInstalledApplication cmdlet retrieves installed applications from a source Pool
        using Get-HCSApplication and adds the specified application(s) to the Pool Group via a PATCH request.
        One or more Application IDs (AcsId) must be provided. Each ID is validated against the source pool's
        applications — missing IDs are reported and skipped; valid ones are added.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER PoolGroupId
        The ID of the Pool Group to add applications to.
    .PARAMETER SourcePoolId
        The Pool ID to retrieve applications from. Applications discovered in this pool will be added to the Pool Group.
    .PARAMETER AcsId
        One or more ACS IDs of the applications to add. Each ID is validated against the source pool.
        IDs not found in the source pool are skipped with an error message.
    .PARAMETER DisplayName
        Optional. One or more application display names to additionally filter by after AcsId matching.
        When -DisplayName is specified, only a single -AcsId value is accepted.
    .EXAMPLE
        New-HCSPreInstalledApplication -PoolGroupId "69a0fdd8a20a2aae5ed93863" -SourcePoolId "69a0fcf7601728eab36c0c79" -AcsId "abc123"
    .EXAMPLE
        New-HCSPreInstalledApplication -PoolGroupId "69a0fdd8a20a2aae5ed93863" -SourcePoolId "69a0fcf7601728eab36c0c79" -AcsId @("abc123", "def456", "ghi789")
    .EXAMPLE
        New-HCSPreInstalledApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "69a0fdd8a20a2aae5ed93863" -SourcePoolId "69a0fcf7601728eab36c0c79" -AcsId "abc123"
    #>
    [CmdletBinding(SupportsShouldProcess)]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$PoolGroupId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$SourcePoolId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String[]]$AcsId,

        [Parameter(Mandatory = $false)]
        [String[]]$DisplayName
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Enforce single AcsId when -DisplayName is specified
    if ($DisplayName -and $AcsId.Count -gt 1) {
        Write-Host -ForegroundColor Red "New-HCSPreInstalledApplication: When -DisplayName is specified, only a single -AcsId value is allowed to avoid ambiguity."
        return
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Validate source PoolId
    $invalidPools = Confirm-HCSPoolId -PoolId $SourcePoolId -OrgId $OrgId
    if ($invalidPools.Count -gt 0) {
        Write-Host -ForegroundColor Red "New-HCSPreInstalledApplication: SourcePoolId '$SourcePoolId' is invalid or not found in OrgId: $OrgId"
        return
    }

    # Retrieve applications from source pool (Detailed needed for icons + full field mapping)
    Write-Verbose "Retrieving applications from SourcePoolId: $SourcePoolId"
    $sourceApps = Get-HCSApplication -OrgId $OrgId -PoolId $SourcePoolId -Detailed

    if (-not $sourceApps -or $sourceApps.Count -eq 0) {
        Write-Host -ForegroundColor Yellow "New-HCSPreInstalledApplication: No applications found in SourcePoolId '$SourcePoolId'"
        return
    }
    Write-Verbose "Retrieved $($sourceApps.Count) application(s) from source pool"

    # Build a lookup of acsId -> app item for fast validation
    $appLookup = @{}
    foreach ($item in $sourceApps) {
        $detail = if ($item.applicationByPoolDetails) { $item.applicationByPoolDetails[0] } else { $null }
        if ($detail -and $detail.acsId) {
            $appLookup[$detail.acsId] = $item
        }
    }

    # Validate each provided AcsId and collect found/missing
    $validApps   = [System.Collections.Generic.List[object]]::new()
    $missingIds  = [System.Collections.Generic.List[string]]::new()

    foreach ($id in $AcsId) {
        if ($appLookup.ContainsKey($id)) {
            $validApps.Add($appLookup[$id])
            Write-Verbose "AcsId '$id' found in source pool"
        }
        else {
            $missingIds.Add($id)
            Write-Host -ForegroundColor Red "New-HCSPreInstalledApplication: AcsId '$id' not found in SourcePoolId '$SourcePoolId' - skipping"
        }
    }

    if ($missingIds.Count -gt 0) {
        Write-Host -ForegroundColor Yellow "New-HCSPreInstalledApplication: $($missingIds.Count) AcsId(s) not found and will be skipped: $($missingIds -join ', ')"
    }

    if ($validApps.Count -eq 0) {
        Write-Host -ForegroundColor Red "New-HCSPreInstalledApplication: None of the provided AcsId(s) were found in SourcePoolId '$SourcePoolId'. Nothing to add."
        return
    }

    # Optional additional filter by DisplayName - matches displayName first, falls back to name
    if ($DisplayName) {
        $validApps = @($validApps | Where-Object {
            $effectiveName = if ($_.application.displayName) { $_.application.displayName } else { $_.application.name }
            $DisplayName -contains $effectiveName
        })
        if (-not $validApps -or $validApps.Count -eq 0) {
            Write-Host -ForegroundColor Yellow "New-HCSPreInstalledApplication: No applications matched the specified DisplayName filter after ApplicationId validation: $($DisplayName -join ', ')"
            return
        }
        Write-Verbose "Filtered to $($validApps.Count) application(s) matching DisplayName filter"
    }

    Write-Verbose "Proceeding with $($validApps.Count) valid application(s)"

    # Map valid apps to applicationsToAdd payload format
    $applicationsToAdd = @(foreach ($item in $validApps) {
        $app    = $item.application
        $detail = if ($item.applicationByPoolDetails) { $item.applicationByPoolDetails[0] } else { $null }

        if (-not $detail) {
            Write-Verbose "Skipping '$($app.name)' - no pool detail found"
            continue
        }

        @{
            applicationType = "INSTALLED_POOL"
            id              = $detail.acsId
            version         = $detail.applicationVersion
            publisher       = $detail.publisher
            path            = $detail.applicationPath
            name            = $app.name
            displayName     = $app.name
            templateIds     = @($detail.poolId)
            icons           = $app.icons
        }
    })

    if ($applicationsToAdd.Count -eq 0) {
        Write-Host -ForegroundColor Yellow "New-HCSPreInstalledApplication: No valid applications to add after mapping"
        return
    }

    $bodyObj = @{ applicationsToAdd = $applicationsToAdd }
    $body = $bodyObj | ConvertTo-Json -Depth 10
    Write-Verbose "Payload: $body"

    try {
        $url = "https://cloud-sg.horizon.omnissa.com/portal/v5/pools/$PoolGroupId"
        Write-Verbose "PATCH URL: $url"

        if ($PSCmdlet.ShouldProcess($PoolGroupId, "Add $($applicationsToAdd.Count) application(s) to Pool Group")) {
            $response = Invoke-RestMethod -Uri $url -Method PATCH -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
            Write-Host -ForegroundColor Green "New-HCSPreInstalledApplication: Successfully added $($applicationsToAdd.Count) application(s) to Pool Group '$PoolGroupId'"
            return $response
        }
    }
    catch {
        Write-Host -ForegroundColor Red "New-HCSPreInstalledApplication: Unable to add applications to Pool Group '$PoolGroupId'"
        $string_err = $_ | Out-String
        Write-Host $string_err
        return
    }
}


function Get-HCSPoolGroupApplications {
    <#
    .SYNOPSIS
        Retrieves applications assigned to a Pool Group.
    .DESCRIPTION
        The Get-HCSPoolGroupApplications cmdlet retrieves all applications configured in a specified
        Pool Group. By default, returns a flat summary of key fields. Use -Detailed to get the full
        raw API response objects including icons, registered extensions, and all metadata.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER PoolGroupId
        The ID of the Pool Group to retrieve applications for.
    .PARAMETER Detailed
        When specified, returns the complete raw API response objects for each application entry.
    .EXAMPLE
        Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff"
    .EXAMPLE
        Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff" | Format-Table -AutoSize
    .EXAMPLE
        Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff" -Detailed
    .EXAMPLE
        # Filter only INSTALLED_POOL apps
        Get-HCSPoolGroupApplications -PoolGroupId "699736406808cbba4425ccff" | Where-Object { $_.ApplicationType -eq "INSTALLED_POOL" }
    .EXAMPLE
        Get-HCSPoolGroupApplications -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "699736406808cbba4425ccff"
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$PoolGroupId,

        [Parameter(Mandatory = $false)]
        [Switch]$Detailed
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    $appsBody = @{ poolAppMappings = @(@{ poolId = $PoolGroupId }) } | ConvertTo-Json -Depth 5
    Write-Verbose "Request body: $appsBody"

    try {
        $page    = 0
        $allApps = [System.Collections.Generic.List[object]]::new()
        $isLast  = $false

        do {
            $pagedUrl = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools/apps" + "?size=1000&page=$page&sort=asc"
            Write-Verbose "Fetching page $page - URL: $pagedUrl"
            $appsResponse = Invoke-RestMethod -Uri $pagedUrl -Method POST -Headers $headers -ContentType 'application/json' -Body $appsBody -ErrorAction Stop

            if ($appsResponse.content) {
                $allApps.AddRange([object[]]$appsResponse.content)
            }
            $isLast = if ($appsResponse.PSObject.Properties.Name -contains 'last') { [bool]$appsResponse.last } else { $true }
            Write-Verbose "Page $page | Last: $isLast | Running total: $($allApps.Count)"
            $page++
        } while (-not $isLast)

        Write-Verbose "Total application entries retrieved: $($allApps.Count)"

        if ($Detailed) {
            return $allApps
        }
        else {
            return $allApps | ForEach-Object {
                $firstApp = if ($_.applications -and $_.applications.Count -gt 0) { $_.applications[0] } else { $null }
                [PSCustomObject]@{
                    AppDisplayName  = $_.appDisplayName
                    AppPublisher    = $_.appPublisher
                    ApplicationType = $_.applicationType
                    AppVersions     = if ($_.appVersions) { $_.appVersions -join ', ' } else { $null }
                    Disabled        = $_.disabled
                    AcsId           = if ($firstApp) { $firstApp.id } else { $null }
                    PoolId          = if ($firstApp -and $firstApp.templateIds) { $firstApp.templateIds[0] } else { $null }
                    AppGroupId      = $_.appGroupId
                }
            }
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSPoolGroupApplications: Unable to retrieve applications for PoolGroupId '$PoolGroupId'"
        $errDetails = $_ | Out-String
        Write-Host $errDetails
        return
    }
}

function Set-HCSPreInstalledApplication {
    <#
    .SYNOPSIS
        Updates the DisplayName of a pre-installed application in a Pool Group.
    .DESCRIPTION
        The Set-HCSPreInstalledApplication cmdlet updates the displayName of one or more installed
        applications in a Pool Group. Other required payload fields (applicationType, templateIds,
        appTemplateProperties) are automatically retrieved from Get-HCSPoolGroupApplications.
        Only INSTALLED_POOL type applications can be updated with this cmdlet.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER PoolGroupId
        The ID of the Pool Group containing the application to update.
    .PARAMETER AcsId
        The ACS ID of the application to update. Only a single AcsId is accepted per call.
    .PARAMETER DisplayName
        The new display name to set for the application.
    .EXAMPLE
        Set-HCSPreInstalledApplication -PoolGroupId "699736406808cbba4425ccff" -AcsId "6997201c78cfdd010274e2dd" -DisplayName "Character Map - Test"
    .EXAMPLE
        Set-HCSPreInstalledApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "699736406808cbba4425ccff" -AcsId "6997201c78cfdd010274e2dd" -DisplayName "My App"
    .EXAMPLE
        Set-HCSPreInstalledApplication -PoolGroupId "699736406808cbba4425ccff" -AcsId "6997201c78cfdd010274e2dd" -DisplayName "Character Map - Test" -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess)]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$PoolGroupId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$AcsId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$DisplayName
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Retrieve current application details from the Pool Group
    Write-Verbose "Retrieving application details from PoolGroupId: $PoolGroupId"
    $pgApps = Get-HCSPoolGroupApplications -OrgId $OrgId -PoolGroupId $PoolGroupId -Detailed

    if (-not $pgApps -or $pgApps.Count -eq 0) {
        Write-Host -ForegroundColor Red "Set-HCSPreInstalledApplication: No applications found in PoolGroupId '$PoolGroupId'"
        return
    }

    # Find the entry matching the provided AcsId
    $matchedEntry = $null
    $matchedApp   = $null
    foreach ($entry in $pgApps) {
        if ($entry.applications) {
            $app = $entry.applications | Where-Object { $_.id -eq $AcsId }
            if ($app) {
                $matchedEntry = $entry
                $matchedApp   = $app
                break
            }
        }
    }

    if (-not $matchedApp) {
        Write-Host -ForegroundColor Red "Set-HCSPreInstalledApplication: AcsId '$AcsId' not found in PoolGroupId '$PoolGroupId'"
        return
    }

    # Enforce INSTALLED_POOL type only
    if ($matchedApp.applicationType -ne 'INSTALLED_POOL') {
        Write-Host -ForegroundColor Red "Set-HCSPreInstalledApplication: AcsId '$AcsId' ('$($matchedEntry.appDisplayName)') has applicationType '$($matchedApp.applicationType)' — only INSTALLED_POOL applications can be updated with this cmdlet."
        return
    }

    Write-Verbose "Found application: '$($matchedEntry.appDisplayName)' | Current displayName: '$($matchedApp.displayName)' | ApplicationType: $($matchedApp.applicationType)"

    # Build payload using retrieved values
    $appTemplateProps = if ($matchedApp.PSObject.Properties.Name -contains 'appTemplateProperties' -and $matchedApp.appTemplateProperties) {
        $matchedApp.appTemplateProperties
    } else {
        @()
    }

    $applicationsToUpdate = @(
        @{
            applicationType      = $matchedApp.applicationType
            id                   = $AcsId
            displayName          = $DisplayName
            templateIds          = $matchedApp.templateIds
            appTemplateProperties = $appTemplateProps
        }
    )

    $bodyObj = @{ applicationsToUpdate = $applicationsToUpdate }
    $body = $bodyObj | ConvertTo-Json -Depth 10
    Write-Verbose "Payload: $body"

    try {
        $url = "https://cloud-sg.horizon.omnissa.com/portal/v4/pools/$PoolGroupId"
        Write-Verbose "PATCH URL: $url"

        if ($PSCmdlet.ShouldProcess($PoolGroupId, "Update displayName of AcsId '$AcsId' to '$DisplayName'")) {
            $response = Invoke-RestMethod -Uri $url -Method PATCH -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
            Write-Host -ForegroundColor Green "Set-HCSPreInstalledApplication: Successfully updated displayName of '$($matchedEntry.appDisplayName)' to '$DisplayName' in PoolGroupId '$PoolGroupId'"
            return $response
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Set-HCSPreInstalledApplication: Unable to update application in PoolGroupId '$PoolGroupId'"
        $errDetails = $_ | Out-String
        Write-Host $errDetails
        return
    }
}

function Get-HCSManualApplication {
    <#
    .SYNOPSIS
        Retrieves manually published applications for an organization.
    .DESCRIPTION
        The Get-HCSManualApplication cmdlet retrieves all manually created applications in
        the Omnissa Horizon next-gen app-management service.
        By default, returns all apps including those already assigned to a Pool Group.
        Use -ExcludeInUse to list only apps that are not yet assigned to any Pool Group.
        Use -Detailed to get the full raw API response objects.
    .PARAMETER OrgId
        The long OrgId of the organization. If omitted, the value is derived from the current access token.
    .PARAMETER PoolGroupId
        Optional. When specified, filters results to manual applications belonging to the given Pool Group.
        Maps to pool_group_id in the API query.
    .PARAMETER ExcludeInUse
        When specified, excludes applications that are already assigned to a Pool Group.
        Maps to exclude_in_use=true in the API query. Default: returns all apps (exclude_in_use=false).
    .PARAMETER Detailed
        When specified, returns the full raw API response objects including icons, appSpecDetails,
        poolGroupId and all metadata fields.
    .EXAMPLE
        # List all manual apps in the org
        Get-HCSManualApplication
    .EXAMPLE
        # List only manual apps NOT yet assigned to any Pool Group
        Get-HCSManualApplication -ExcludeInUse
    .EXAMPLE
        # List manual apps assigned to a specific Pool Group
        Get-HCSManualApplication -PoolGroupId "697b16aa5ea894d28bf877fd"
    .EXAMPLE
        # Full raw details
        Get-HCSManualApplication -Detailed
    .EXAMPLE
        Get-HCSManualApplication -OrgId f9b98412-658b-45db-a06b-000000000000
    .EXAMPLE
        Get-HCSManualApplication -OrgId f9b98412-658b-45db-a06b-000000000000 -PoolGroupId "697b16aa5ea894d28bf877fd" -ExcludeInUse | Format-Table -AutoSize
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [String]$PoolGroupId,

        [Parameter(Mandatory = $false)]
        [Switch]$ExcludeInUse,

        [Parameter(Mandatory = $false)]
        [Switch]$Detailed
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    $currentTime = (Get-Date).AddMinutes(5)
    if ($currentTime -lt $tokenExpiry) {
        Write-Verbose "Token is valid"
    }
    else {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    $excludeInUseValue = if ($ExcludeInUse) { 'true' } else { 'false' }
    Write-Verbose "ExcludeInUse: $excludeInUseValue"

    # Build optional pool_group_id fragment
    $poolGroupParam = if ($PSBoundParameters.ContainsKey('PoolGroupId') -and $PoolGroupId) {
        "&pool_group_id=$PoolGroupId"
    } else { '' }
    Write-Verbose "PoolGroupId filter: $(if ($poolGroupParam) { $PoolGroupId } else { 'none' })"

    try {
        $page    = 0
        $allApps = [System.Collections.Generic.List[object]]::new()
        $isLast  = $false

        do {
            $url = "https://cloud-sg.horizon.omnissa.com/app-management/v2/apps/manual" + "?org_id=$OrgId&exclude_in_use=$excludeInUseValue" + $poolGroupParam + "&page=$page&size=1000"
            Write-Verbose "Fetching page $page - URL: $url"

            $response = Invoke-RestMethod -Uri $url -Method GET -Headers $headers -ErrorAction Stop

            if ($response.content) {
                $allApps.AddRange([object[]]$response.content)
            }
            $isLast = if ($response.PSObject.Properties.Name -contains 'last') { [bool]$response.last } else { $true }
            Write-Verbose "Page $page | Last: $isLast | Running total: $($allApps.Count)"
            $page++
        } while (-not $isLast)

        Write-Verbose "Total manual applications retrieved: $($allApps.Count)"

        if ($Detailed) {
            return $allApps
        }
        else {
            return $allApps | ForEach-Object {
                [PSCustomObject]@{
                    Name            = $_.name
                    DisplayName     = $_.displayName
                    Publisher       = $_.publisher
                    Version         = $_.version
                    ApplicationPath = $_.applicationPath
                    Location        = $_.location
                    Id              = $_.id
                    PoolGroupId     = $_.poolGroupId
                }
            }
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSManualApplication: Unable to retrieve manual applications for OrgId '$OrgId'"
        $errDetails = $_ | Out-String
        Write-Host $errDetails
        return
    }
}

# AppVolume related cmdlets

function Get-HCSAVApps {
    <#
    .SYNOPSIS
        Retrieves all AV applications for a specific org.
    .DESCRIPTION
        Retrieves AV applications and optionally includes their app versions if specified.
        By default Include_AppVersion is $false for faster list responses. Set to $true only
        when full nested version/package details are needed.
    .PARAMETER OrgId
        Long OrgId of the organization.
    .PARAMETER Include_AppVersion
        Specifies whether to include complete app version details. Default: $false.
        Set to $true to retrieve full nested data (versions, packages, etc.) — note this is slower.
    .PARAMETER ApplicationId
        Optional. Retrieve details for a specific application by its ID.
    .EXAMPLE
        Get-HCSAVApps -OrgId f9b98412-658b-45db-a06b-000000000000
    .EXAMPLE
        Get-HCSAVApps -OrgId f9b98412-658b-45db-a06b-000000000000 -Include_AppVersion $true
    .EXAMPLE
        Get-HCSAVApps -OrgId f9b98412-658b-45db-a06b-000000000000 -ApplicationId 6xxxxxxxx
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [bool]$Include_AppVersion = $false,

        [Parameter(Mandatory = $false)]
        [String]$ApplicationId
    )

    # Set headers for API calls
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Token validation — decode once and reuse for both expiry check and OrgId extraction
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Resolve OrgId from token if not provided
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if ($OrgId) {
            Write-Verbose "OrgId resolved from token: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Single application by ID — use existing URL as-is
    if ($ApplicationId) {
        $url = "https://cloud-sg.horizon.omnissa.com/av-appies/v1/applications/$ApplicationId" + "?org_id=$OrgId&include_complete=$($Include_AppVersion.ToString().ToLower())"
        Write-Verbose "Using URL: $url"
        try {
            $data = Invoke-RestMethod -Uri $url -Method GET -Headers $headers -ErrorAction Stop
            Write-Verbose "$data"
            return $data
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSAVApps: Unable to retrieve AV Application for the given ApplicationId - $ApplicationId"
            Write-Host $_.Exception.Message
        }
        return
    }

    # Base URL without page param — page number is appended per request to avoid duplicate params
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/av-appies/v1/applications?org_id=$OrgId&size=500&sort=updatedAt,desc&include_complete=$($Include_AppVersion.ToString().ToLower())"
    Write-Verbose "Fetching page 0: $baseUrl&page=0"

    try {
        # Fetch page 0 to determine total page count
        $response = Invoke-RestMethod -Uri "$baseUrl&page=0" -Method GET -Headers $headers -ErrorAction Stop

        $totalPages = $response.totalPages
        Write-Verbose "Total pages: $totalPages"

        if ($totalPages -le 1) {
            # Single page — return immediately
            return $response.content
        }

        Write-Verbose "Large dataset detected ($totalPages pages). Fetching remaining pages..."

        # Seed result list with page 0 content
        $dataArray = [System.Collections.Generic.List[object]]::new()
        $response.content | ForEach-Object { $dataArray.Add($_) }

        # Fetch remaining pages — parallel on PS7+, sequential fallback for PS5
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            $token      = $env:HCSAccessToken
            $remainingPages = 1..($totalPages - 1)

            $parallelResults = $remainingPages | ForEach-Object -Parallel {
                $pageUrl = "$using:baseUrl&page=$_"
                Write-Verbose "Parallel fetch - page $_"
                try {
                    $r = Invoke-RestMethod -Uri $pageUrl -Method GET `
                        -Headers @{ 'Authorization' = "Bearer $using:token"; 'Accept' = "application/json" } `
                        -ErrorAction Stop
                    $r.content
                }
                catch {
                    Write-Warning "Get-HCSAVApps: Failed to fetch page $_ : $($_.Exception.Message)"
                }
            } -ThrottleLimit 5

            $parallelResults | Where-Object { $_ } | ForEach-Object { $dataArray.Add($_) }
        }
        else {
            # PS5 sequential fallback
            for ($page = 1; $page -lt $totalPages; $page++) {
                Write-Verbose "Fetching page $page"
                $pagedData = Invoke-RestMethod -Uri "$baseUrl&page=$page" -Method GET -Headers $headers -ErrorAction Stop
                $pagedData.content | ForEach-Object { $dataArray.Add($_) }
            }
        }

        return $dataArray

    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAVApps: Unable to retrieve AV Applications"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSAvAppVersions {
    <#
    .SYNOPSIS
        Retrieves all AV Versions with applications for a specific org
    .DESCRIPTION
        The Get-HCSAvAppVersions cmdlet is utilized to retrieve information about the appvolume versions created in next-gen with its configured properties. 
        When the Get-HCSAvAppVersions cmdlet is used with OrgID and Include_Applicaion enabled, it will provide details of all the appvolumes applications with appversions.
    .PARAMETER OrgId
        Every organization in the next-gen has a long OrgId and a short OrgId. Kindly copy the long OrgId and input it into this parameter.
    .PARAMETER Summary
        Returns a condensed table view with key fields:
        AppVersionId, Name, ApplicationId, Version, LifecycleStage, DeliveryMode,
        Marker, FileName, FileSizeInMB, ProviderInstanceIds, DisplayStatus.
    .PARAMETER ExportFriendly
        Returns the same summary fields as -Summary but with all multi-value fields
        flattened to semicolon-separated strings. Ideal for piping to Export-Csv.
        Can be used with or without -Summary.
    .EXAMPLE
        Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000
    .EXAMPLE
        Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 -Summary | ft -AutoSize
    .EXAMPLE
        Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 -ExportFriendly | Export-Csv -Path .\AppVersions.csv -NoTypeInformation
    .EXAMPLE
        Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 -$Include_AppVersion $true
    .EXAMPLE
        Get-HCSAvAppVersions -OrgId f9b98412-658b-45db-a06b-000000000000 | select Name,version,lifecycleStage,deliveryMode
    .EXAMPLE
        $avinfo=Get-HCSAvApps -OrgId f9b98412-658b-45db-a06b-000000000000
        $avinfo|select Name,version,lifecycleStage,deliveryMode,@{N="Package FilesharePath";E={$_.packages.sourceUri}},@{N="ProviderInstance";E={$_.packages.providerInstanceIds}},@{N="PackageName";E={$_.packages.filename}},@{N="PackageSizeInMB";E={[math]::Round(($_.packages.fileSize)/1MB,2)}} | Format-Table
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [bool]$Include_Applicaion = $false,

        [Parameter(Mandatory = $false)]
        [String]$AppVersionId,

        [Parameter(Mandatory = $false)]
        [switch]$Summary,

        [Parameter(Mandatory = $false)]
        [switch]$ExportFriendly
    )

    # Set headers for API calls
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Token validation
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
            Write-Verbose "OrgId set to: $OrgId"
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    # Helper: condensed summary object (arrays kept as arrays — display-friendly)
    $toSummary = {
        param($v)
        [PSCustomObject]@{
            AppVersionId        = $v.id
            Name                = $v.name
            ApplicationId       = $v.applicationId
            Version             = $v.version
            LifecycleStage      = $v.lifecycleStage
            DeliveryMode        = $v.deliveryMode
            Marker              = $v.markerIds -join ', '
            FileName            = $v.packages.filename -join ', '
            FileSizeInMB        = [math]::Round(($v.packages.fileSize | Measure-Object -Sum).Sum / 1MB, 2)
            ProviderInstanceIds = ($v.packages.providerInstanceIds | ForEach-Object { $_ }) -join ', '
            DisplayStatus       = $v.displayStatus
            CapableOnDemand     = $v.capableOnDemand
        }
    }

    # Helper: export-friendly object (all fields as flat strings — CSV-safe)
    $toExport = {
        param($v)
        [PSCustomObject]@{
            AppVersionId        = $v.id
            Name                = $v.name
            ApplicationId       = $v.applicationId
            Version             = $v.version
            LifecycleStage      = $v.lifecycleStage
            DeliveryMode        = $v.deliveryMode
            Marker              = ($v.markerIds -join ';')
            FileName            = ($v.packages.filename -join ';')
            FileSizeInMB        = [math]::Round(($v.packages.fileSize | Measure-Object -Sum).Sum / 1MB, 2)
            ProviderInstanceIds = (($v.packages.providerInstanceIds | ForEach-Object { $_ }) -join ';')
            DisplayStatus       = $v.displayStatus
            CapableOnDemand     = $v.capableOnDemand
        }
    }

    # Determine output transform
    $transform = if ($ExportFriendly) { $toExport } elseif ($Summary) { $toSummary } else { $null }

    if ($OrgId -and $AppVersionId) {
        $url = "https://cloud-sg.horizon.omnissa.com/av-appies/v1/app-versions/$AppVersionId" + "?org_id=$OrgId&include_complete=$($Include_Applicaion)&sort=asc&size=1000"
        Write-Verbose "Using URL: $url"
        try {
            $data = Invoke-RestMethod -Uri $url -Method GET -Headers $headers -ErrorAction Stop
            Write-Verbose "$data"
            if ($transform) { return & $transform $data }
            return $data
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSAvAppVersions: Unable to retrieve AV AppVersion Details for the given AppVersionId - $AppVersionId"
            Write-Host $_.Exception.Message
        }
    }
    else {
        $url = "https://cloud-sg.horizon.omnissa.com/av-appies/v1/app-versions" + "?org_id=$OrgId&include_complete=$($Include_Applicaion)&sort=asc&size=1000"
        Write-Verbose "Using URL: $url"
        try {
            $dataPublishedApp = Get-RetrieveByPage -url $url -Method GET
            if ($transform) { return $dataPublishedApp | ForEach-Object { & $transform $_ } }
            return $dataPublishedApp
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSAvAppVersions: Unable to retrieve AV AppVersion Details"
            Write-Host $_.Exception.Message
        }
    }
}

function Get-HCSAvAppShortcuts {
    <#
    .SYNOPSIS
        Retrieves all AV App Shortcuts for a specific org.
    .DESCRIPTION
        Retrieves all AV App Shortcuts for a specific org.
    .PARAMETER OrgId
        Long OrgId of the organization.
    .PARAMETER Include_Application
        When $true, includes full application details in each shortcut. Default: $false.
        Set to $true only when application details are needed — note this is slower.
    .EXAMPLE
        Get-HCSAvAppShortcuts -OrgId f9b98412-658b-45db-a06b-000000000000
        Get-HCSAvAppShortcuts -OrgId f9b98412-658b-45db-a06b-000000000000 -Include_Application $true
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [bool]$Include_Application = $false
    )

    # Set headers for API calls
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = "application/json"
    }

    # Token validation
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -gt $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Resolve OrgId from token if not provided
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if ($OrgId) {
            Write-Verbose "OrgId resolved from token: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Base URL — no page param here; appended per request to avoid duplicate params
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/av-appies/v1/app-shortcuts?hide_duplicates=false&include_application=$($Include_Application.ToString().ToLower())&org_id=$OrgId&size=500&sort=asc"
    Write-Verbose "Fetching page 0: $baseUrl&page=0"

    try {
        # Fetch page 0 first; only paginate if the API reports more pages
        $response = Invoke-RestMethod -Uri "$baseUrl&page=0" -Method GET -Headers $headers -ErrorAction Stop

        $totalPages = $response.totalPages
        Write-Verbose "Total pages: $totalPages"

        if ($totalPages -le 1) {
            return $response.content
        }

        Write-Verbose "Multiple pages detected ($totalPages). Fetching remaining pages..."

        $dataArray = [System.Collections.Generic.List[object]]::new()
        $response.content | ForEach-Object { $dataArray.Add($_) }

        # Parallel fetch on PS7+, sequential fallback for PS5
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            $token = $env:HCSAccessToken
            $parallelResults = 1..($totalPages - 1) | ForEach-Object -Parallel {
                try {
                    $r = Invoke-RestMethod -Uri "$using:baseUrl&page=$_" -Method GET `
                        -Headers @{ 'Authorization' = "Bearer $using:token"; 'Accept' = "application/json" } `
                        -ErrorAction Stop
                    $r.content
                }
                catch {
                    Write-Warning "Get-HCSAvAppShortcuts: Failed to fetch page $_ : $($_.Exception.Message)"
                }
            } -ThrottleLimit 5

            $parallelResults | Where-Object { $_ } | ForEach-Object { $dataArray.Add($_) }
        }
        else {
            for ($page = 1; $page -lt $totalPages; $page++) {
                Write-Verbose "Fetching page $page"
                $pagedData = Invoke-RestMethod -Uri "$baseUrl&page=$page" -Method GET -Headers $headers -ErrorAction Stop
                $pagedData.content | ForEach-Object { $dataArray.Add($_) }
            }
        }

        return $dataArray
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAvAppShortcuts: Unable to retrieve AV App Shortcuts"
        Write-Host $_.Exception.Message
    }
}

function Get-HCSAVEntitlements {
    <#
        .SYNOPSIS
            Retrieves the AppVolume entitlements.
        .DESCRIPTION
            Retrieves the AppVolume entitlements.
            OrgId is mandatory; ApplicationId can be piped in.
            while using with pipeline, it will take the OrgId from the piped object.
            If ApplicationId is not provided, it will retrieve all entitlements for the specified OrgId.
            When used with pipeline, the application name from the piped object will be included in the output response.
        .PARAMETER OrgId
            Long OrgId of the organization (can be piped).
        .PARAMETER ApplicationId
            ApplicationId (can be piped from Get-HCSAvApps)
        .EXAMPLE
            Get-HCSAvApps -OrgId xxx | Get-HCSAVEntitlements

            Get-HCSAvApps -OrgId xxx -ApplicationId "6xxxxxxxx" | Get-HCSAVEntitlements
        .NOTES
            When used in a pipeline, the function will automatically include the ApplicationName property in the output response.
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$OrgId,

        [Parameter(Mandatory = $false, ValueFromPipelineByPropertyName = $true)]
        [string]$ApplicationId
    )

    process {
        $headers = @{                               
            'Authorization' = "Bearer $env:HCSAccessToken"
            'Content-Type'  = "application/json"
        }

        $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
        Write-Verbose $tokenexpiry
        if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
            Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
            return
        }
        Write-Verbose "Token is valid"

        # If OrgId not provided, try to extract from token context_name
        if (-not $OrgId) {
            $tokenOrg = Get-HCSTokenContextName
            if ($tokenOrg) {
                Write-Verbose "Using orgId from token context: $tokenOrg"
                $OrgId = $tokenOrg
                Write-Verbose "OrgId set to: $OrgId"
            }
        }
        elseif ($OrgId) {
            Write-Verbose "Using provided OrgId: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }

        # Prefer pipeline values if not explicitly set
        write-Verbose "Processing input: OrgId = $OrgId, ApplicationId = $ApplicationId"
        $orgIdValue = $OrgId
        $appIdValue = $ApplicationId
        $appNameValue = $null
        
        if (-not $orgIdValue -and $_ -and $_.OrgId) {
            $orgIdValue = $_.OrgId
            write-Verbose "Using OrgId from piped object: $orgIdValue"
        }
        if (-not $appIdValue -and $_ -and $_.id) {
            $appIdValue = $_.id
            write-Verbose "Using ApplicationId from piped object: $appIdValue"
        }
        # Capture application name from piped object
        if ($_ -and $_.name) {
            $appNameValue = $_.name
            write-Verbose "Using Application Name from piped object: $appNameValue"
        }
        Write-Verbose "OrgId: $orgIdValue, ApplicationId: $appIdValue, ApplicationName: $appNameValue"



        if (-not $orgIdValue){
            Write-Host -ForegroundColor Red "OrgId is mandatory. Please provide the OrgId."
            return
        }

        if ($applicationId) {
            write-Verbose "ApplicationId is provided: $appIdValue"
            $urlAVEN = "https://cloud-sg.horizon.omnissa.com/av-entitlements/v1/app-entitlements?org_id=$orgId&page=0&search=applicationId%20%24eq%20" + "$appIdValue&size=1000&sort=asc"
        }
        elseif ($appIdValue) {
            Write-Verbose "AppIdValue: $appIdValue"
            $urlAVEN = "https://cloud-sg.horizon.omnissa.com/av-entitlements/v1/app-entitlements?org_id=$orgId&page=0&search=applicationId%20%24eq%20" + "$appIdValue&size=1000&sort=asc"
        }
        else {
            $urlAVEN = "https://cloud-sg.horizon.omnissa.com/av-entitlements/v1/app-entitlements?org_id=$orgId&page=0&size=1000&sort=asc"
        }
        write-Verbose "AV Entitlements URl - $urlAVEN"

        try {
            $response = Invoke-RestMethod "$urlAVEN" -Method 'GET' -Headers $headers -ErrorAction Stop
            Write-Verbose "API response - $response"
            $pageCount = $response.totalPages

            if ($pageCount -eq 1 -or $pageCount -eq 0) {
                # Add application name to each entitlement object if available
                if ($appNameValue -and $response.content) {
                    foreach ($entitlement in $response.content) {
                        try{
                            $entitlement | Add-Member -MemberType NoteProperty -Name "ApplicationName" -Value $appNameValue -Force
                        } catch {
                            Write-Verbose "Error adding ApplicationName to entitlement: $_"
                            $entitlement | Add-Member -MemberType NoteProperty -Name "ApplicationName" -Value "Unknown" -Force
                        }  
                    }
                }
                return $response.content
            }
            else {
                $pagedResponse = Get-RetrieveByPage -url $urlAVEN -Method GET
                # Add application name to each entitlement object if available
                if ($appNameValue -and $pagedResponse) {
                    foreach ($entitlement in $pagedResponse) {
                        try{
                            $entitlement | Add-Member -MemberType NoteProperty -Name "ApplicationName" -Value $appNameValue -Force
                        } catch {
                            Write-Verbose "Error adding ApplicationName to entitlement: $_"
                            $entitlement | Add-Member -MemberType NoteProperty -Name "ApplicationName" -Value "Unknown" -Force
                        } 
                    }
                }
                return $pagedResponse
            }
        }
        catch {
            Write-Host -ForegroundColor Red "Error retrieving AV Entitlement details: $_"
        }
    }
}

function Get-HCSAvAppsEntitlements {
    <#
    .SYNOPSIS
        Retrieves entitlements for all AV applications in an organization.

    .DESCRIPTION
        Fetches all AV applications and all AV entitlements in two bulk API calls, then
        joins them in memory — significantly faster than per-app serial API calls.
        Entity name resolution (user/group display name) requires Get-HCSUsers / Get-HCSGroups
        from the main HCS module. Use -ResolveNames to attempt resolution; omit it to skip
        and use the raw entityId as the name instead (default, no extra API calls).

    .PARAMETER OrgId
        Long OrgId of the organization. Derived from token if omitted.

    .PARAMETER ApplicationId
        Optional. Filter results to a specific application.

    .PARAMETER ResolveNames
        When specified, attempts to resolve user/group entityId to display names using
        Get-HCSUsers and Get-HCSGroups. Requires those cmdlets to be loaded. Omit for
        faster output using raw entityId as the name.

    .EXAMPLE
        Get-HCSAvAppsEntitlements
        Get-HCSAvAppsEntitlements -OrgId "1234567890"
        Get-HCSAvAppsEntitlements -OrgId "1234567890" -ApplicationId "app-987654321"
        Get-HCSAvAppsEntitlements -OrgId "1234567890" -ResolveNames

    .NOTES
        Requires a valid HCS access token in $env:HCSAccessToken.
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$ApplicationId,

        [Parameter(Mandatory = $false)]
        [switch]$ResolveNames
    )

    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Content-Type'  = "application/json"
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Resolve OrgId from token if not provided
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if ($OrgId) {
            Write-Verbose "OrgId resolved from token: $OrgId"
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # --- Bulk fetch: 2 API calls total instead of N ---

    # 1. Fetch all AV apps (or just the one if ApplicationId provided)
    Write-Verbose "Fetching AV applications..."
    if ($ApplicationId) {
        $dataAvApps = Get-HCSAVApps -OrgId $OrgId -ApplicationId $ApplicationId
        if ($dataAvApps) { $dataAvApps = @($dataAvApps) }
    }
    else {
        $dataAvApps = Get-HCSAVApps -OrgId $OrgId
    }

    if (-not $dataAvApps) {
        Write-Host -ForegroundColor Red "Get-HCSAvAppsEntitlements: Unable to retrieve AV App details"
        return
    }
    Write-Verbose "Retrieved $($dataAvApps.Count) AV apps"

    # 2. Fetch ALL entitlements in a single call — no per-app filtering
    Write-Verbose "Fetching all AV entitlements in bulk..."
    $allEntitlements = Get-HCSAVEntitlements -OrgId $OrgId

    # Build a lookup hashtable: applicationId -> list of entitlements (O(1) lookup)
    $entitlementMap = @{}
    if ($allEntitlements) {
        foreach ($ent in $allEntitlements) {
            $appKey = $ent.applicationId
            if (-not $entitlementMap.ContainsKey($appKey)) {
                $entitlementMap[$appKey] = [System.Collections.Generic.List[object]]::new()
            }
            $entitlementMap[$appKey].Add($ent)
        }
        Write-Verbose "Built entitlement map with $($entitlementMap.Count) applications"
    }

    # --- Join apps with entitlements in memory ---

    # If ResolveNames requested: pre-resolve all unique entity IDs once before the join loop.
    # Deduplication is the key win — each unique entityId is resolved exactly once regardless
    # of how many apps it is entitled to.
    # NOTE: ForEach-Object -Parallel cannot be used here because Get-HCSUsers / Get-HCSGroups
    # are session-defined functions that are not available in isolated parallel runspaces.
    $nameCache = @{}   # entityId -> resolved display name

    if ($ResolveNames -and $allEntitlements) {
        $uniqueUsers  = @($allEntitlements | Where-Object { $_.entityType -and $_.entityType.ToLower() -eq 'user'  } | Select-Object -ExpandProperty entityId -Unique)
        $uniqueGroups = @($allEntitlements | Where-Object { $_.entityType -and $_.entityType.ToLower() -eq 'group' } | Select-Object -ExpandProperty entityId -Unique)

        Write-Verbose "Resolving $($uniqueUsers.Count) unique users and $($uniqueGroups.Count) unique groups (deduplicated)..."

        foreach ($uid in $uniqueUsers) {
            try {
                $u = Get-HCSUsers -OrgId $OrgId -UserId $uid -ErrorAction Stop
                $nameCache[$uid] = if ($u.userName) { $u.userName } else { $uid }
            }
            catch {
                Write-Verbose "Could not resolve user $uid : $($_.Exception.Message)"
                $nameCache[$uid] = $uid
            }
        }
        foreach ($gid in $uniqueGroups) {
            try {
                $g = Get-HCSGroups -OrgId $OrgId -GroupId $gid -ErrorAction Stop
                $nameCache[$gid] = if ($g.displayName) { $g.displayName } else { $gid }
            }
            catch {
                Write-Verbose "Could not resolve group $gid : $($_.Exception.Message)"
                $nameCache[$gid] = $gid
            }
        }
        Write-Verbose "Name resolution complete. Resolved $($nameCache.Count) unique entities."
    }

    # Final join — pure in-memory, no further API calls
    foreach ($Avapp in $dataAvApps) {
        $avAppId   = $Avapp.id
        $avAppName = $Avapp.name
        $appEntitlements = $entitlementMap[$avAppId]

        if (-not $appEntitlements) {
            [PSCustomObject]@{
                AvAppName                  = $avAppName
                AvAppId                    = $avAppId
                AvEntitlementId            = 'NA'
                AvEntitlementType          = 'NA'
                AvEntitlementName          = 'NA'
                AVEntitlementApplicationId = 'NA'
            }
            continue
        }

        foreach ($ent in $appEntitlements) {
            # Use pre-resolved name from cache; fall back to raw entityId
            $entName = if ($ResolveNames -and $nameCache.ContainsKey($ent.entityId)) {
                $nameCache[$ent.entityId]
            } else {
                $ent.entityId
            }

            [PSCustomObject]@{
                AvAppName                  = $avAppName
                AvAppId                    = $avAppId
                AvEntitlementId            = $ent.entityId
                AvEntitlementType          = $ent.entityType
                AvEntitlementName          = $entName
                AVEntitlementApplicationId = $ent.applicationId
            }
        }
    }
}

function Get-HCSAVFileShares {
    <#
        .SYNOPSIS
            Retrieves APP VOLUMES File Share details.
        .DESCRIPTION
            Retrieves APP VOLUMES File Share details
            OrgId & EntitlementId's are mandatory 
        .PARAMETER OrgId
            Optinal Parameter, Org ID will be retrieved from the token itself
        .PARAMETER ProviderId
            Provide the ProviderId to retrieve the file shares
        .EXAMPLE
            # Remove the eititlement 
                Get-HCSAVFileShares -ProviderId 672bxxxxxx4exxd 

    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [string]$ProviderId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [string]$OrgId

    )

    # Common headers
    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"; 
        'Content-Type'  = "application/json";
    }

    # Token validity check
    $tokenexpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    Write-Verbose $tokenexpiry
    if ((Get-Date).AddMinutes(5) -ge $tokenexpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # If OrgId not provided, try to extract from token context_name
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using orgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
    }
    elseif ($OrgId) {
        Write-Verbose "Using provided OrgId: $OrgId"
    }
    else {
        Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
        return
    }

    try {
        $urlAVFileShares = "https://cloud-sg.horizon.omnissa.com/av-fileshare/v1/storage-accounts?size=100&page=0&search=infraProviderInstanceId%20%24eq%20" + "$ProviderInstanceId"
        Write-Verbose "Using URL: $urlAVFileShares"
        $AVFileSharesResponse = (Invoke-RestMethod -Uri $urlAVFileShares -Method GET -Headers $headers -ErrorAction Stop)
        write-Verbose $AVFileSharesResponse
        return $AVFileSharesResponse.content

    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAVFileShares: Failed to retrieve the AV FileShares"
        Write-Host ($_ | Out-String)
        return
    }


}


# --- HelpDesk --

function Get-HCSHDEntitlement {
    <#
    .SYNOPSIS
        Retrieves Helpdesk entitlements for a specific user.
    .DESCRIPTION
        Calls the Helpdesk v1 entitlements API to return all pool group entitlements
        assigned to the specified user, including pool details, session counts, and
        active machine/session assignments.
        To resolve a userName to a UserId, use Get-HCSUsers -UserName <username>.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER UserId
        The unique user ID (UUID) to retrieve entitlements for.
        Use Get-HCSUsers to look up the UserId for a given user name.
    .EXAMPLE
        Get-HCSHDEntitlement -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    .EXAMPLE
        Get-HCSHDEntitlement -OrgId 9929988f-17e4-40a6-93cb-3da039f68736 -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$UserId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Validate token
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }

    $url = "https://cloud-sg.horizon.omnissa.com/helpdesk/v1/entitlements?org_id=$OrgId&userId=$UserId"
    Write-Verbose "Request URL: $url"

    try {
        $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        if ($response.errors -and $response.errors.Count -gt 0) {
            Write-Host -ForegroundColor Yellow "API returned errors:"
            $response.errors | ForEach-Object { Write-Host -ForegroundColor Yellow "  $_" }
        }
        return $response.succeeded
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSHDEntitlement: Unable to retrieve entitlements"
        Write-Host ($_ | Out-String)
    }
}

function Get-HCSHDUserSession {
    <#
    .SYNOPSIS
        Retrieves active/recent Helpdesk sessions for a specific user.
    .DESCRIPTION
        Calls the Helpdesk v1 sessions API to return all current and recent sessions
        for the specified user, including session status, VM details, pool, and edge info.
        To resolve a userName to a UserId, use Get-HCSUsers -UserName <username>.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER UserId
        The unique user ID (UUID) to retrieve sessions for.
        Use Get-HCSUsers to look up the UserId for a given user name.
    .EXAMPLE
        Get-HCSHDUserSession -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    .EXAMPLE
        Get-HCSHDUserSession -OrgId 9929988f-17e4-40a6-93cb-3da039f68736 -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$UserId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Validate token
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }

    $url = "https://cloud-sg.horizon.omnissa.com/helpdesk/v1/sessions?org_id=$OrgId&userId=$UserId"
    Write-Verbose "Request URL: $url"

    try {
        $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        if ($response.errors -and $response.errors.Count -gt 0) {
            Write-Host -ForegroundColor Yellow "API returned errors:"
            $response.errors | ForEach-Object { Write-Host -ForegroundColor Yellow "  $_" }
        }
        return $response.succeeded
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSHDUserSession: Unable to retrieve user sessions"
        Write-Host ($_ | Out-String)
    }
}

function Get-HCSHDUserVM {
    <#
    .SYNOPSIS
        Retrieves all VMs associated with a specific user via the Helpdesk API.
    .DESCRIPTION
        Calls the Helpdesk v1 fetch-user-vms endpoint (POST) to return all VMs
        the user has access to, including power state, agent status, pool details,
        session status, and hibernation state.
        To resolve a userName to a UserId, use Get-HCSUsers -UserName <username>.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER UserId
        The unique user ID (UUID) to fetch VMs for.
        Use Get-HCSUsers to look up the UserId for a given user name.
    .EXAMPLE
        Get-HCSHDUserVM -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    .EXAMPLE
        Get-HCSHDUserVM -OrgId 9929988f-17e4-40a6-93cb-3da039f68736 -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$UserId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
        'Content-Type'  = 'application/json'
    }

    # Validate token
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }

    $url  = "https://cloud-sg.horizon.omnissa.com/helpdesk/v1/fetch-user-vms?org_id=$OrgId"
    $body = @{ userId = $UserId } | ConvertTo-Json -Compress
    Write-Verbose "Request URL: $url"
    Write-Verbose "Request Body: $body"

    try {
        $response = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $body -ErrorAction Stop
        if ($response.errors -and $response.errors.Count -gt 0) {
            Write-Host -ForegroundColor Yellow "API returned errors:"
            $response.errors | ForEach-Object { Write-Host -ForegroundColor Yellow "  $_" }
        }
        return $response.succeeded
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSHDUserVM: Unable to retrieve user VMs"
        Write-Host ($_ | Out-String)
    }
}

function Get-HCSHDPublishedApps {
    <#
    .SYNOPSIS
        Retrieves published application entitlements for a specific user via the Helpdesk API.
    .DESCRIPTION
        Calls the Helpdesk v1 entitlements/published-apps endpoint to return all
        published applications the user is entitled to, including app names, versions,
        pool group associations, and app types.
        To resolve a userName to a UserId, use Get-HCSUsers -UserName <username>.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER UserId
        The unique user ID (UUID) to retrieve published app entitlements for.
        Use Get-HCSUsers to look up the UserId for a given user name.
    .EXAMPLE
        Get-HCSHDPublishedApps -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    .EXAMPLE
        Get-HCSHDPublishedApps -OrgId 9929988f-17e4-40a6-93cb-3da039f68736 -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$UserId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Validate token
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }

    $url = "https://cloud-sg.horizon.omnissa.com/helpdesk/v1/entitlements/published-apps?org_id=$OrgId&user_id=$UserId"
    Write-Verbose "Request URL: $url"

    try {
        $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        if ($response.errors -and $response.errors.Count -gt 0) {
            Write-Host -ForegroundColor Yellow "API returned errors:"
            $response.errors | ForEach-Object { Write-Host -ForegroundColor Yellow "  $_" }
        }
        return $response.content
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSHDPublishedApps: Unable to retrieve published app entitlements"
        Write-Host ($_ | Out-String)
    }
}

function Get-HCSHDAVApps {
    <#
    .SYNOPSIS
        Retrieves App Volumes application entitlements for a specific user via the Helpdesk API.
    .DESCRIPTION
        Calls the Helpdesk v1 entitlements/av-apps endpoint to return all App Volumes
        application entitlements the user has, including application/version details,
        delivery mode, lifecycle stage, and associated pool group.
        To resolve a userName to a UserId, use Get-HCSUsers -UserName <username>.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER UserId
        The unique user ID (UUID) to retrieve AV app entitlements for.
        Use Get-HCSUsers to look up the UserId for a given user name.
    .EXAMPLE
        Get-HCSHDAVApps -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    .EXAMPLE
        Get-HCSHDAVApps -OrgId 9929988f-17e4-40a6-93cb-3da039f68736 -UserId 203334b5-03a8-48b5-844e-e17094e76ba7
    #>
    [CmdletBinding()]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $true)]
        [String]$UserId
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Validate token
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }

    $url = "https://cloud-sg.horizon.omnissa.com/helpdesk/v1/entitlements/av-apps?org_id=$OrgId&user_id=$UserId"
    Write-Verbose "Request URL: $url"

    try {
        $response = Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        if ($response.errors -and $response.errors.Count -gt 0) {
            Write-Host -ForegroundColor Yellow "API returned errors:"
            $response.errors | ForEach-Object { Write-Host -ForegroundColor Yellow "  $_" }
        }
        return $response.content
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSHDAVApps: Unable to retrieve AV app entitlements"
        Write-Host ($_ | Out-String)
    }
}

# --- Pool VM related operations ---

function Get-HCSPoolVM {
    <#
    .SYNOPSIS
        Fetch all provisioned VM details in a specific pool of the Horizon next-gen environment.
    .DESCRIPTION
        Retrieves information about the virtual machines (VMs) created in the next-gen system,
        along with their configured properties. Fetches all provisioned VMs based on the
        specified PoolId or PoolName, with optional server-side filtering.
    .PARAMETER OrgId
        Organization ID (long OrgId). If omitted, derived from the current access token.
    .PARAMETER PoolId
        Pool ID for a specific pool.
    .PARAMETER PoolName
        Pool name. Used to look up the PoolId automatically. Not required if PoolId is provided.
    .PARAMETER VMId
        Optional. Provide a specific VM name/ID to retrieve details for that VM only.
    .PARAMETER IncludeSessions
        Optional. Include session information alongside VM details.
        Accepts: $true or $false. Omit to let the API use its default (no session data).
    .PARAMETER ExcludeAssignedVM
        Optional. When $true, excludes VMs that are assigned to a user with no free sessions
        (i.e. fully occupied assigned VMs).
        Accepts: $true or $false. Omit to return all VMs regardless of assignment state.
    .PARAMETER HibernateEnabled
        Optional. Filter VMs by hibernate enablement.
        Accepts: $true (hibernate-enabled VMs only), $false (non-hibernated VMs only).
        Omit to return all VMs regardless of hibernate state.
    .EXAMPLE
        Get-HCSPoolVM -PoolId 66a2334g33xxxx
    .EXAMPLE
        Get-HCSPoolVM -PoolId 66a2334g33xxxx -VMId test-vm-001
    .EXAMPLE
        # Include session info alongside VM data
        Get-HCSPoolVM -PoolId 66a2334g33xxxx -IncludeSessions $true
    .EXAMPLE
        # Exclude fully-occupied assigned VMs and only return non-hibernate VMs
        Get-HCSPoolVM -PoolId 66a2334g33xxxx -ExcludeAssignedVM $true -HibernateEnabled $false
    .EXAMPLE
        # Get basic details of VMs in a pool
        Get-HCSPoolVM -PoolId 66axxxxx | Select-Object id,powerState,lifecycleStatus,agentStatus,sessionPlacementStatus | Format-Table -AutoSize
    .EXAMPLE
        # List VMs with their image version
        Get-HCSPoolVM -PoolName PoolA | Select-Object id,lifecycleStatus,powerState,haiAgentVersion,@{N="Image - Version";E={$imagedetails=($_.image);$pos=$imagedetails.IndexOf("/images/");$parts=(($imagedetails.SubString($pos+1)).Split("/"));$parts[1,3]}} | Format-Table
    .EXAMPLE
        # Count VMs by lifecycleStatus or power state
        (Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.lifecycleStatus -eq "PROVISIONED" }).count
        (Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.powerState -eq "poweredOn" -and $_.lifecycleStatus -eq "PROVISIONED" }).count
        (Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.powerState -eq "poweredOff" -and $_.lifecycleStatus -eq "PROVISIONED" }).count
        (Get-HCSPoolVM -PoolName PoolA | Where-Object { $_.lifecycleStatus -eq "PROVISIONING" }).count
    #>
    [CmdletBinding(DefaultParameterSetName = 'OrgId')]
    Param(
        [ValidateNotNullOrEmpty()]
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [String]$PoolId,

        [Parameter(Mandatory = $false)]
        [String]$PoolName,

        [Parameter(Mandatory = $false)]
        [String]$VMId,

        [Parameter(Mandatory = $false)]
        [System.Nullable[bool]]$IncludeSessions,

        [Parameter(Mandatory = $false)]
        [System.Nullable[bool]]$ExcludeAssignedVM,

        [Parameter(Mandatory = $false)]
        [System.Nullable[bool]]$HibernateEnabled
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using OrgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Require PoolId or PoolName
    if (-not $PSBoundParameters.ContainsKey('PoolId') -and -not $PSBoundParameters.ContainsKey('PoolName')) {
        Write-Host -ForegroundColor Red "Get-HCSPoolVM: Please provide either -PoolId or -PoolName"
        return
    }

    # Resolve PoolName to PoolId
    if (-not $PSBoundParameters.ContainsKey('PoolId') -and $PSBoundParameters.ContainsKey('PoolName')) {
        try {
            $PoolId = (Get-HCSPool -OrgId $OrgId | Where-Object { $_.name -like $PoolName }).id
            if (-not $PoolId) {
                Write-Host -ForegroundColor Red "Get-HCSPoolVM: No pool found with name '$PoolName'"
                return
            }
            Write-Verbose "Resolved PoolName '$PoolName' to PoolId: $PoolId"
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSPoolVM: Error retrieving Pool ID for '$PoolName'"
            Write-Host ($_ | Out-String)
            return
        }
    }

    # Single-VM lookup
    if ($VMId) {
        $url = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$PoolId/vms/$VMId" + "?org_id=$OrgId"
        Write-Verbose "Single VM URL: $url"
        try {
            return Invoke-RestMethod -Uri $url -Method Get -Headers $headers -ErrorAction Stop
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSPoolVM: Error retrieving details for VM '$VMId'"
            Write-Host ($_ | Out-String)
            return
        }
    }

    # Build base URL — optional filter params appended only when explicitly provided
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$PoolId/vms?org_id=$OrgId&size=1000"

    if ($PSBoundParameters.ContainsKey('ExcludeAssignedVM') -and $null -ne $ExcludeAssignedVM) {
        $baseUrl += "&exclude_vms_with_no_available_sessions=" + $ExcludeAssignedVM.ToString().ToLower()
    }
    if ($PSBoundParameters.ContainsKey('HibernateEnabled') -and $null -ne $HibernateEnabled) {
        $baseUrl += "&hibernateEnabled=" + $HibernateEnabled.ToString().ToLower()
    }
    if ($PSBoundParameters.ContainsKey('IncludeSessions') -and $null -ne $IncludeSessions) {
        $baseUrl += "&include_sessions=" + $IncludeSessions.ToString().ToLower()
    }

    Write-Verbose "Base URL: $baseUrl"

    try {
        # Fetch page 0
        $firstPage  = Invoke-RestMethod -Uri "$baseUrl&page=0" -Method Get -Headers $headers -ErrorAction Stop
        $totalPages = $firstPage.totalPages
        $allResults = [System.Collections.Generic.List[object]]::new()
        $firstPage.content | ForEach-Object { $allResults.Add($_) }

        Write-Verbose "Total pages: $totalPages"

        # Fetch remaining pages
        if ($totalPages -gt 1) {
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                $remainingResults = 1..($totalPages - 1) | ForEach-Object -Parallel {
                    $page    = $_
                    $pageUrl = "$using:baseUrl&page=$page"
                    try {
                        $r = Invoke-RestMethod -Uri $pageUrl -Method Get -Headers $using:headers -ErrorAction Stop
                        $r.content
                    }
                    catch {
                        Write-Warning "Get-HCSPoolVM: Failed to fetch page $page — $($_.Exception.Message)"
                    }
                } -ThrottleLimit 5
                $remainingResults | ForEach-Object { $allResults.Add($_) }
            }
            else {
                for ($page = 1; $page -lt $totalPages; $page++) {
                    $pageUrl = "$baseUrl&page=$page"
                    Write-Verbose "Fetching page ${page}: $pageUrl"
                    $pagedResults = Invoke-RestMethod -Uri $pageUrl -Method Get -Headers $headers -ErrorAction Stop
                    $pagedResults.content | ForEach-Object { $allResults.Add($_) }
                }
            }
        }

        if ($allResults.Count -eq 0) {
            $filterMsg = @()
            if ($PSBoundParameters.ContainsKey('ExcludeAssignedVM') -and $null -ne $ExcludeAssignedVM) {
                $filterMsg += "ExcludeAssignedVM=$ExcludeAssignedVM"
            }
            if ($PSBoundParameters.ContainsKey('HibernateEnabled') -and $null -ne $HibernateEnabled) {
                $filterMsg += "HibernateEnabled=$HibernateEnabled"
            }
            if ($PSBoundParameters.ContainsKey('IncludeSessions') -and $null -ne $IncludeSessions) {
                $filterMsg += "IncludeSessions=$IncludeSessions"
            }
            $filterStr = if ($filterMsg.Count -gt 0) { " with filter(s): " + ($filterMsg -join ", ") } else { "" }
            Write-Host -ForegroundColor Yellow "Get-HCSPoolVM: No VMs found for PoolId '$PoolId'$filterStr"
            return
        }

        return $allResults
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSPoolVM: Error retrieving Pool VM details."
        Write-Host ($_ | Out-String)
        return
    }
}

function Start-HCSVM {
    <#
    .SYNOPSIS
        Power on one or more VMs in a pool.
    .DESCRIPTION
        Sends a bulk powerOn request for one or more VMs within the specified pool.
        The API accepts a list of VM IDs and issues the action asynchronously, returning HTTP 202 on success.
        All VMs must belong to the same pool/template.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER PoolId
        The pool (template) ID that the VMs belong to.
    .PARAMETER VMId
        One or more VM names/IDs to power on. Accepts an array: -VMId "vm1","vm2"
    .EXAMPLE
        Start-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "sso-proxy-000"
    .EXAMPLE
        Start-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "vm-001","vm-002","vm-003"
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $true)]
        [String]$PoolId,

        [Parameter(Mandatory = $true)]
        [String[]]$VMId
    )

    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired. Renew the token using Get-HCSAccessToken and run the command again."
        return
    }
    Write-Verbose "Token is valid"

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
        'Content-Type'  = 'application/json'
    }

    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Verify all requested VMs exist and are in a startable power state
    $skipStates = @('PoweredOn', 'PoweringOn', 'PoweringOff')
    try {
        $notFound      = @()
        $notEligible   = @()
        $toStart       = @()
        foreach ($id in $VMId) {
            $vm = Get-HCSPoolVM -OrgId $OrgId -PoolId $PoolId -VMId $id
            if (-not $vm) {
                $notFound += $id
            }
            elseif ($vm.powerState -in $skipStates) {
                $notEligible += "$id (current state: $($vm.powerState))"
            }
            else {
                $toStart += $id
            }
        }
        if ($notFound) {
            Write-Host -ForegroundColor Red "Start-HCSVM: The following VM(s) were not found in pool '$PoolId': $($notFound -join ', ')"
            return
        }
        if ($notEligible) {
            foreach ($entry in $notEligible) {
                Write-Host -ForegroundColor Yellow "Start-HCSVM: Skipping $entry — already powered on or in transition."
            }
        }
        if ($toStart.Count -eq 0) {
            Write-Host -ForegroundColor Yellow "Start-HCSVM: No eligible VMs to start. All requested VMs are already PoweredOn, PoweringOn, or PoweringOff."
            return
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Start-HCSVM: Unable to validate VMs in pool '$PoolId'"
        Write-Host ($_ | Out-String)
        return
    }

    $url  = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$PoolId/vms?action=powerOn&org_id=$OrgId"
    $body = @{ ids = $toStart } | ConvertTo-Json -Compress
    Write-Verbose "URL: $url"
    Write-Verbose "Body: $body"

    try {
        $response = Invoke-WebRequest -Uri $url -Method Post -Headers $headers -Body $body -ErrorAction Stop
        if ($response.StatusCode -eq 202) {
            Write-Host -ForegroundColor Green "Start-HCSVM: PowerOn request accepted for: $($toStart -join ', ')"
        }
        else {
            Write-Host -ForegroundColor Yellow "Start-HCSVM: Unexpected status $($response.StatusCode) — $($response.StatusDescription)"
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Start-HCSVM: Unable to issue PowerOn request"
        Write-Host ($_ | Out-String)
    }
}

function Stop-HCSVM {
    <#
    .SYNOPSIS
        Shutdown or power off one or more VMs in a pool.
    .DESCRIPTION
        By default, sends a graceful shutdown (OS-level) request for one or more VMs within the specified pool.
        Use -Force to send a hard power-off instead (equivalent to pulling the power cable — no OS shutdown).

        Action mapping:
          Default (-Force not set) → action=shutdown   (graceful OS shutdown)
          -Force                   → action=powerOff   (hard power off, immediate)

        The API issues the action asynchronously and returns HTTP 202 on success.
        All VMs must belong to the same pool/template, and must be in PoweredOn state.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER PoolId
        The pool (template) ID that the VMs belong to.
    .PARAMETER VMId
        One or more VM names/IDs to stop. Accepts an array: -VMId "vm1","vm2"
    .PARAMETER Force
        When specified, issues a hard power-off (powerOff) instead of a graceful shutdown.
        Use when the VM is unresponsive or when an immediate stop is required.
    .EXAMPLE
        # Graceful OS shutdown (default)
        Stop-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "sso-proxy-000"
    .EXAMPLE
        # Hard power-off
        Stop-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "sso-proxy-000" -Force
    .EXAMPLE
        # Graceful shutdown of multiple VMs
        Stop-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "vm-001","vm-002","vm-003"
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $true)]
        [String]$PoolId,

        [Parameter(Mandatory = $true)]
        [String[]]$VMId,

        [Parameter(Mandatory = $false)]
        [Switch]$Force
    )

    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired. Renew the token using Get-HCSAccessToken and run the command again."
        return
    }
    Write-Verbose "Token is valid"

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
        'Content-Type'  = 'application/json'
    }

    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Determine action
    $action      = if ($Force) { 'powerOff' } else { 'shutdown' }
    $actionLabel = if ($Force) { 'Hard PowerOff' } else { 'Graceful Shutdown' }
    Write-Verbose "Action: $actionLabel ($action)"

    # Verify VMs exist and are in PoweredOn state
    try {
        $notFound     = @()
        $notPoweredOn = @()
        $toStop       = @()
        foreach ($id in $VMId) {
            $vm = Get-HCSPoolVM -OrgId $OrgId -PoolId $PoolId -VMId $id
            if (-not $vm) {
                $notFound += $id
            }
            elseif ($vm.powerState -ne 'PoweredOn') {
                $notPoweredOn += "$id (current state: $($vm.powerState))"
            }
            else {
                $toStop += $id
            }
        }
        if ($notFound) {
            Write-Host -ForegroundColor Red "Stop-HCSVM: The following VM(s) were not found in pool '$PoolId': $($notFound -join ', ')"
            return
        }
        if ($notPoweredOn) {
            Write-Host -ForegroundColor Yellow "Stop-HCSVM: The following VM(s) are not PoweredOn and will be skipped: $($notPoweredOn -join ', ')"
        }
        if (-not $toStop) {
            Write-Host -ForegroundColor Yellow "Stop-HCSVM: No VMs eligible for $actionLabel — all provided VMs are already PoweredOff or in an intermediate state."
            return
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Stop-HCSVM: Unable to validate VMs in pool '$PoolId'"
        Write-Host ($_ | Out-String)
        return
    }

    $url  = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$PoolId/vms?action=$action&org_id=$OrgId"
    $body = @{ ids = $toStop } | ConvertTo-Json -Compress
    Write-Verbose "URL: $url"
    Write-Verbose "Body: $body"

    try {
        $response = Invoke-WebRequest -Uri $url -Method Post -Headers $headers -Body $body -ErrorAction Stop
        if ($response.StatusCode -eq 202) {
            Write-Host -ForegroundColor Green "Stop-HCSVM: $actionLabel request accepted for: $($toStop -join ', ')"
        }
        else {
            Write-Host -ForegroundColor Yellow "Stop-HCSVM: Unexpected status $($response.StatusCode) — $($response.StatusDescription)"
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Stop-HCSVM: Unable to issue $actionLabel request"
        Write-Host ($_ | Out-String)
    }
}

function Restart-HCSVM {
    <#
    .SYNOPSIS
        Restart one or more VMs in a pool.
    .DESCRIPTION
        Sends a bulk restart request for one or more VMs within the specified pool.
        The API accepts a list of VM IDs and issues the action asynchronously, returning HTTP 202 on success.
        All VMs must belong to the same pool/template.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER PoolId
        The pool (template) ID that the VMs belong to.
    .PARAMETER VMId
        One or more VM names/IDs to restart. Accepts an array: -VMId "vm1","vm2"
    .EXAMPLE
        Restart-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "sso-proxy-000"
    .EXAMPLE
        Restart-HCSVM -PoolId 6979a53c88c0cd0d8eea7f04 -VMId "vm-001","vm-002","vm-003"
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [String]$OrgId,

        [Parameter(Mandatory = $true)]
        [String]$PoolId,

        [Parameter(Mandatory = $true)]
        [String[]]$VMId
    )

    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired. Renew the token using Get-HCSAccessToken and run the command again."
        return
    }
    Write-Verbose "Token is valid"

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
        'Content-Type'  = 'application/json'
    }

    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Verify all requested VMs exist in the pool
    try {
        $notFound = @()
        foreach ($id in $VMId) {
            $vm = Get-HCSPoolVM -OrgId $OrgId -PoolId $PoolId -VMId $id
            if (-not $vm) { $notFound += $id }
        }
        if ($notFound) {
            Write-Host -ForegroundColor Red "Restart-HCSVM: The following VM(s) were not found in pool '$PoolId': $($notFound -join ', ')"
            return
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Restart-HCSVM: Unable to validate VMs in pool '$PoolId'"
        Write-Host ($_ | Out-String)
        return
    }

    $url  = "https://cloud-sg.horizon.omnissa.com/admin/v2/templates/$PoolId/vms?action=restart&org_id=$OrgId"
    $body = @{ ids = $VMId } | ConvertTo-Json -Compress
    Write-Verbose "URL: $url"
    Write-Verbose "Body: $body"

    try {
        $response = Invoke-WebRequest -Uri $url -Method Post -Headers $headers -Body $body -ErrorAction Stop
        if ($response.StatusCode -eq 202) {
            Write-Host -ForegroundColor Green "Restart-HCSVM: Restart request accepted for: $($VMId -join ', ')"
        }
        else {
            Write-Host -ForegroundColor Yellow "Restart-HCSVM: Unexpected status $($response.StatusCode) — $($response.StatusDescription)"
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Restart-HCSVM: Unable to issue Restart request"
        Write-Host ($_ | Out-String)
    }
}


# --- User Desktop Mapping related ---

function Get-HCSUserDesktopMapping {
    <#
    .SYNOPSIS
        Retrieves user-to-desktop mapping details with flexible filtering.
    .DESCRIPTION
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
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .PARAMETER PoolId
        Optional. Filter by pool (template) ID. Maps to 'templateId' in the API query.
    .PARAMETER PoolGroupId
        Optional. Filter by pool group ID. Maps to 'poolId' in the API query.
    .PARAMETER UserId
        Optional. Filter mappings for a specific user GUID.
    .PARAMETER EntitlementId
        Optional. Filter mappings for a specific entitlement ID.
    .EXAMPLE
        # All mappings in the org
        Get-HCSUserDesktopMapping

    .EXAMPLE
        # Mappings for a specific pool
        Get-HCSUserDesktopMapping -PoolId '6979a53c88c0cd0d8eea7f04'

    .EXAMPLE
        # Mappings for a specific pool group
        Get-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814'

    .EXAMPLE
        # All mappings for a specific user
        Get-HCSUserDesktopMapping -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9'

    .EXAMPLE
        # User's mapping in a specific pool
        Get-HCSUserDesktopMapping -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9' -PoolId '6979a53c88c0cd0d8eea7f04'

    .EXAMPLE
        # Narrowest filter — user + pool group + entitlement
        Get-HCSUserDesktopMapping -UserId 'f5ca49db-...' -PoolGroupId '6979a55...' -EntitlementId 'ent-abc123'
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$PoolId,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$PoolGroupId,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$UserId,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$EntitlementId
    )

    # --- Token check ---
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired — renew using Get-HCSAccessToken and run the command again."
        return
    }
    Write-Verbose "Token is valid."

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # --- OrgId ---
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "Get-HCSUserDesktopMapping: OrgId not provided and could not be derived from token. Provide -OrgId."
            return
        }
        Write-Verbose "OrgId auto-derived from token: $OrgId"
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # --- Build active filter summary for verbose output ---
    $activeFilters = [System.Collections.Generic.List[string]]::new()
    $activeFilters.Add("OrgId=$OrgId")
    if ($PoolId)        { $activeFilters.Add("PoolId=$PoolId") }
    if ($PoolGroupId)   { $activeFilters.Add("PoolGroupId=$PoolGroupId") }
    if ($UserId)        { $activeFilters.Add("UserId=$UserId") }
    if ($EntitlementId) { $activeFilters.Add("EntitlementId=$EntitlementId") }
    Write-Verbose "Active filters: $($activeFilters -join ' | ')"

    # --- Build base URL with mandatory org_id ---
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/portal/v1/userdesktopmapping?org_id=$OrgId&size=1000"

    # Append optional filter query params
    if ($PoolId)        { $baseUrl += "&templateId=$PoolId" }
    if ($PoolGroupId)   { $baseUrl += "&poolId=$PoolGroupId" }
    if ($UserId)        { $baseUrl += "&userId=$UserId" }
    if ($EntitlementId) { $baseUrl += "&entitlementId=$EntitlementId" }

    Write-Verbose "Base URL (page 0): $baseUrl"

    # --- Paginate and collect all results ---
    $allMappings = [System.Collections.Generic.List[object]]::new()
    $page   = 0
    $isLast = $false

    do {
        $pageUrl = $baseUrl + "&page=$page"
        Write-Verbose "Fetching page ${page}: $pageUrl"

        try {
            $response = Invoke-RestMethod -Uri $pageUrl -Method Get -Headers $headers -ErrorAction Stop
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSUserDesktopMapping: API call failed on page ${page}."
            Write-Host ($_ | Out-String)
            return
        }

        # Handle both paginated { content, last } and flat array responses
        if ($response.PSObject.Properties.Name -contains 'content') {
            $pageItems = $response.content
            $isLast    = if ($response.PSObject.Properties.Name -contains 'last') { [bool]$response.last } else { $true }
        }
        else {
            # Flat/non-paginated response — treat entire result as single page
            $pageItems = @($response)
            $isLast    = $true
        }

        $count = if ($pageItems) { @($pageItems).Count } else { 0 }
        Write-Verbose "Page ${page}: received $count item(s) | Last page: $isLast"

        if ($pageItems) {
            $allMappings.AddRange([object[]]@($pageItems))
        }

        $page++
    } while (-not $isLast)

    Write-Verbose "Total mappings retrieved: $($allMappings.Count)"

    if ($allMappings.Count -eq 0) {
        Write-Host -ForegroundColor Yellow "Get-HCSUserDesktopMapping: No mappings found for the supplied filter(s): $($activeFilters -join ' | ')"
        return
    }

    return $allMappings
}

function New-HCSUserDesktopMapping {
    <#
    .SYNOPSIS
        Assigns a user to a specific VM in a Pool Group (dedicated desktop mapping).
    .DESCRIPTION
        Creates a user-to-desktop mapping by calling the HCS bulk user-desktop mapping API.
        The user, pool group, and pool (template) are all validated before the mapping is created.

        If -PoolId is omitted the cmdlet automatically resolves it from the pool group's template list.
        If the pool group has more than one template you must supply -PoolId explicitly.

        userName is resolved automatically from -UserId via Get-HCSUsers.
    .PARAMETER PoolGroupId
        The Pool Group ID the VM belongs to. Maps to 'poolId' in the API payload.
    .PARAMETER VMId
        The VM name or ID to assign to the user.
    .PARAMETER UserId
        The user's GUID/ID. Use Get-HCSUsers -UserName <name> to look this up.
        Since search through userName is not a good choice for validation, this cmdlet requires the UserId to be provided directly.
        The cmdlet then looks up the userName for this UserId and includes it in the payload for better readability of the mapping. This also allows for an optional cross-check against a provided -UserName for added safety.
        UserName through search will list all the matching users so it's not a good choice for validation, hence requiring UserId is a safer approach.
    .PARAMETER UserName
        Optional. If provided, cross-checked against the userName returned by Get-HCSUsers for the given UserId.
        The mapping is aborted if there is a mismatch, acting as an extra safety check.
    .PARAMETER PoolId
        Optional. The pool (template) ID within the pool group. Maps to 'templateId' in the payload.
        If omitted and the pool group has exactly one template, that template is used automatically.
    .PARAMETER OrgId
        Long OrgId of the organization. If omitted, derived from the current access token.
    .EXAMPLE
        New-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9'
    .EXAMPLE
        New-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9' -UserName 'sandeep'
    .EXAMPLE
        New-HCSUserDesktopMapping -PoolGroupId '6979a55664df8c47ec993814' -PoolId '6979a53c88c0cd0d8eea7f04' -VMId 'sso-proxy-000' -UserId 'f5ca49db-9270-4ccf-bb6b-70eaae487fd9'
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $true)]
        [String]$PoolGroupId,

        [Parameter(Mandatory = $true)]
        [String]$VMId,

        [Parameter(Mandatory = $true)]
        [String]$UserId,

        [Parameter(Mandatory = $false)]
        [String]$UserName,

        [Parameter(Mandatory = $false)]
        [String]$PoolId,

        [Parameter(Mandatory = $false)]
        [String]$OrgId
    )

    # --- Token check ---
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired. Renew the token using Get-HCSAccessToken and run the command again."
        return
    }
    Write-Verbose "Token is valid"

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
        'Content-Type'  = 'application/json'
    }

    # --- OrgId ---
    if (-not $OrgId) {
        $OrgId = Get-HCSTokenContextName
        if (-not $OrgId) {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
        Write-Verbose "OrgId derived from token: $OrgId"
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # --- Validate PoolGroup & resolve PoolId if not supplied ---
    Write-Verbose "Validating PoolGroup '$PoolGroupId'..."
    try {
        $poolGroup = Get-HCSPoolGroup -OrgId $OrgId -PoolGroupId $PoolGroupId
    }
    catch {
        Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: Error looking up PoolGroup '$PoolGroupId' — $($_.Exception.Message)"
        return
    }
    if (-not $poolGroup) {
        Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: PoolGroup '$PoolGroupId' not found. Aborting."
        return
    }
    Write-Verbose "PoolGroup found: $($poolGroup.name)"

    if (-not $PoolId) {
        $templates = @($poolGroup.templates)
        if ($templates.Count -eq 0) {
            Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: No pools (templates) found in PoolGroup '$PoolGroupId'. Provide -PoolId explicitly."
            return
        }
        elseif ($templates.Count -gt 1) {
            Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: PoolGroup '$PoolGroupId' has $($templates.Count) pools. Specify -PoolId explicitly from:"
            $templates | ForEach-Object { Write-Host "  $($_.id)  ($($_.name))" }
            return
        }
        else {
            $PoolId = $templates[0].id
            Write-Verbose "PoolId auto-resolved from pool group template: $PoolId ($($templates[0].name))"
        }
    }
    else {
        # Validate the supplied PoolId exists within this pool group
        $templateMatch = @($poolGroup.templates) | Where-Object { $_.id -eq $PoolId }
        if (-not $templateMatch) {
            Write-Host -ForegroundColor Yellow "New-HCSUserDesktopMapping: Warning — PoolId '$PoolId' was not found in the templates list of PoolGroup '$PoolGroupId'. Proceeding anyway."
        }
        else {
            Write-Verbose "PoolId '$PoolId' confirmed in pool group"
        }
    }

    # --- Validate user & get userName ---
    Write-Verbose "Validating user '$UserId'..."
    try {
        $user = Get-HCSUsers -OrgId $OrgId -UserId $UserId
    }
    catch {
        Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: Error looking up user '$UserId' — $($_.Exception.Message)"
        return
    }
    if (-not $user) {
        Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: User '$UserId' not found. Aborting."
        return
    }
    $resolvedUserName = $user.userName
    Write-Verbose "User found: $resolvedUserName ($($user.displayName))"

    # --- Cross-check UserName if provided ---
    if ($PSBoundParameters.ContainsKey('UserName') -and $UserName) {
        if ($resolvedUserName -ne $UserName) {
            Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: UserName mismatch — provided '$UserName' but UserId '$UserId' resolves to '$resolvedUserName'. Aborting."
            return
        }
        Write-Verbose "UserName cross-check passed: '$UserName' matches resolved userName."
    }
    $userName = $resolvedUserName

    # --- Pre-flight: check existing mappings for this VM ---
    Write-Verbose "Checking existing mappings for VM '$VMId' in pool group '$PoolGroupId'..."
    try {
        $vmMappings = @(Get-HCSUserDesktopMapping -OrgId $OrgId -PoolGroupId $PoolGroupId -PoolId $PoolId)
        $vmMappings = @($vmMappings | Where-Object { $_.vmId -eq $VMId -or $_.vmName -eq $VMId })
    }
    catch {
        Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: Unable to retrieve existing mappings for VM '$VMId' — $($_.Exception.Message)"
        return
    }

    # Check if this user already has a mapping on this VM
    $existingUserMapping = $vmMappings | Where-Object { $_.userId -eq $UserId }
    if ($existingUserMapping) {
        Write-Host -ForegroundColor Yellow "New-HCSUserDesktopMapping: User '$userName' ($UserId) already has an active mapping on VM '$VMId' in pool group '$($poolGroup.name)'. No action taken."
        return
    }
    Write-Verbose "No existing mapping found for user '$userName' on VM '$VMId'."

    # Enforce max 3 mappings per dedicated VM
    $mappingCount = $vmMappings.Count
    Write-Verbose "Current mapping count for VM '$VMId': $mappingCount / 3"
    if ($mappingCount -ge 3) {
        Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: VM '$VMId' already has $mappingCount mapping(s). Maximum allowed is 3 for a dedicated desktop. Remove an existing mapping before adding a new one."
        return
    }

    # --- Build & send payload ---
    $url = "https://cloud-sg.horizon.omnissa.com/portal/v1/userdesktopmapping/bulk"

    $bodyObj = @{
        poolId               = $PoolGroupId
        orgId                = $OrgId
        userDesktopMappings  = @(
            @{
                userId     = $UserId
                userName   = $userName
                vmId       = $VMId
                templateId = $PoolId
            }
        )
    }
    $body = $bodyObj | ConvertTo-Json -Depth 5 -Compress
    Write-Verbose "URL: $url"
    Write-Verbose "Body: $body"

    try {
        $response = Invoke-WebRequest -Uri $url -Method Post -Headers $headers -Body $body -ErrorAction Stop
        if ($response.StatusCode -in 200, 201, 202) {
            Write-Verbose "New-HCSUserDesktopMapping: Successfully mapped user '$userName' to VM '$VMId' in pool group '$($poolGroup.name)'."
            $result = $response.Content | ConvertFrom-Json
            return $result
        }
        else {
            Write-Host -ForegroundColor Yellow "New-HCSUserDesktopMapping: Unexpected status $($response.StatusCode) — $($response.StatusDescription)"
        }
    }
    catch {
        Write-Host -ForegroundColor Red "New-HCSUserDesktopMapping: Failed to create mapping for user '$userName' / VM '$VMId'"
        Write-Host ($_ | Out-String)
    }
}

# --- Agent Logs ---

function Get-HCSAgentDCT {
    <#
    .SYNOPSIS
        Retrieves Agent DCT log collection statuses from the Horizon next-gen environment.
    .DESCRIPTION
        Fetches the DCT (Diagnostic Collection Tool) log collection status for Agent components.
        Supports pagination and optional client-side filtering by VM ID or Pool (Template) ID.
    .PARAMETER OrgId
        Organization ID. If omitted, derived from the current access token.
    .PARAMETER VmId
        Optional. Filter results to a specific VM ID.
    .PARAMETER PoolId
        Optional. Filter results to a specific Pool (Template) ID.
    .PARAMETER Size
        Number of results per page. Default is 100.
    .PARAMETER DCTLog
        When specified, returns a summary view of only the entries that have a DCT log bundle available,
        showing vmId, createTimestamp, expiryTimestamp, readAccessUri, and initiator.
    .EXAMPLE
        Get-HCSAgentDCT
    .EXAMPLE
        Get-HCSAgentDCT -VmId "HST-Pool-A-001"
    .EXAMPLE
        Get-HCSAgentDCT -PoolId "677fad250ab0067dc606b5ed"
    .EXAMPLE
        Get-HCSAgentDCT -DCTLog
    .EXAMPLE
        Get-HCSAgentDCT -DCTLog | Format-Table -AutoSize
    .EXAMPLE
        Get-HCSAgentDCT | Where-Object { $_.statusAbbr -eq "ERROR" } | Select-Object vmId, errorMessage | Format-Table -AutoSize
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [String]$VmId,

        [Parameter(Mandatory = $false)]
        [String]$PoolId,

        [Parameter(Mandatory = $false)]
        [int]$Size = 100,

        [Parameter(Mandatory = $false)]
        [Switch]$DCTLog
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using OrgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # %20$eq%20 is URL-encoded " $eq " — backtick escapes the $ so PowerShell does not treat it as a variable
    $baseUrl = "https://cloud-sg.horizon.omnissa.com/vm-manager/v2/dct/status/search?org_id=$OrgId&size=$Size&search=component%20`$eq%20AGENT"

    try {
        # Fetch page 0
        $firstPage  = Invoke-RestMethod -Uri "$baseUrl&page=0" -Method Get -Headers $headers -ErrorAction Stop
        $totalPages = $firstPage.totalPages
        $allResults = [System.Collections.Generic.List[object]]::new()
        $firstPage.content | ForEach-Object { $allResults.Add($_) }

        Write-Verbose "Get-HCSAgentDCT: Total pages: $totalPages, Total elements: $($firstPage.totalElements)"

        # Fetch remaining pages
        if ($totalPages -gt 1) {
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                $remainingResults = 1..($totalPages - 1) | ForEach-Object -Parallel {
                    $page    = $_
                    $pageUrl = "$using:baseUrl&page=$page"
                    try {
                        $r = Invoke-RestMethod -Uri $pageUrl -Method Get -Headers $using:headers -ErrorAction Stop
                        $r.content
                    }
                    catch {
                        Write-Warning "Get-HCSAgentDCT: Failed to fetch page $page — $($_.Exception.Message)"
                    }
                } -ThrottleLimit 5
                $remainingResults | ForEach-Object { $allResults.Add($_) }
            }
            else {
                for ($page = 1; $page -lt $totalPages; $page++) {
                    $pageUrl = "$baseUrl&page=$page"
                    Write-Verbose "Fetching page ${page}: $pageUrl"
                    $pagedResults = Invoke-RestMethod -Uri $pageUrl -Method Get -Headers $headers -ErrorAction Stop
                    $pagedResults.content | ForEach-Object { $allResults.Add($_) }
                }
            }
        }

        # Apply client-side filters if specified
        if ($VmId) {
            $allResults = @($allResults | Where-Object { $_.vmId -eq $VmId })
        }
        if ($PoolId) {
            $allResults = @($allResults | Where-Object { $_.templateId -eq $PoolId })
        }

        if ($allResults.Count -eq 0) {
            Write-Host -ForegroundColor Yellow "Get-HCSAgentDCT: No Agent DCT log entries found."
            return
        }

        if ($DCTLog) {
            $withLogs = @($allResults | Where-Object { $_.dctLog })
            if ($withLogs.Count -eq 0) {
                Write-Host -ForegroundColor Yellow "Get-HCSAgentDCT: No entries with a DCT log bundle found."
                return
            }
            return $withLogs | Select-Object vmId,
                @{N = 'createTimestamp';  E = { $_.dctLog.createTimestamp }},
                @{N = 'expiryTimestamp'; E = { $_.dctLog.expiryTimestamp }},
                @{N = 'readAccessUri';   E = { $_.dctLog.readAccessUri }},
                initiator
        }

        return $allResults
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAgentDCT: Error retrieving Agent DCT log status."
        Write-Host ($_ | Out-String)
        return
    }
}

function Invoke-HCSAgentDCT {
    <#
    .SYNOPSIS
        Initiates DCT log collection for an Agent VM in the Horizon next-gen environment.
    .DESCRIPTION
        Triggers Agent DCT (Diagnostic Collection Tool) log collection for a specified VM within
        a given pool. Before initiating, validates that the VM exists and is in a PoweredOn state
        using Get-HCSPoolVM. The PoolId maps to the templateId in the API payload.
    .PARAMETER OrgId
        Organization ID. If omitted, derived from the current access token.
    .PARAMETER PoolId
        Pool ID (Template ID) containing the target VM. Maps to templateId in the API payload.
    .PARAMETER VMId
        The VM ID/name to collect logs from.
    .PARAMETER ProviderLabel
        Optional. Provider label (e.g., "azure"). Defaults to empty string.
    .EXAMPLE
        Invoke-HCSAgentDCT -PoolId "677fad250ab0067dc606b5ed" -VMId "HST-Pool-A-002"
    .EXAMPLE
        Invoke-HCSAgentDCT -PoolId "677fad250ab0067dc606b5ed" -VMId "HST-Pool-A-002" -ProviderLabel "azure"
    #>
    [CmdletBinding()]
    Param(
        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$OrgId,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [String]$PoolId,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [String]$VMId,

        [Parameter(Mandatory = $false)]
        [String]$ProviderLabel = ""
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
        'Content-Type'  = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using OrgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Validate VM exists and is PoweredOn before initiating log collection
    Write-Verbose "Validating VM '$VMId' in Pool '$PoolId'..."
    try {
        $vm = Get-HCSPoolVM -OrgId $OrgId -PoolId $PoolId -VMId $VMId
        if (-not $vm) {
            Write-Host -ForegroundColor Red "Invoke-HCSAgentDCT: VM '$VMId' not found in Pool '$PoolId'. Aborting."
            return
        }
    }
    catch {
        Write-Host -ForegroundColor Red "Invoke-HCSAgentDCT: Failed to validate VM '$VMId'. Error: $($_.Exception.Message)"
        return
    }

    if ($vm.powerState -ne "poweredOn") {
        Write-Host -ForegroundColor Red "Invoke-HCSAgentDCT: VM '$VMId' is not PoweredOn (current state: '$($vm.powerState)'). Log collection requires the VM to be powered on. Aborting."
        return
    }

Write-Verbose "Invoke-HCSAgentDCT: VM '$VMId' is PoweredOn. Proceeding with log collection request."

    $url  = "https://cloud-sg.horizon.omnissa.com/vm-manager/v2/dct?action=create"
    $body = @{
        requestList   = @(
            @{
                templateId = $PoolId
                vmId       = $VMId
            }
        )
        providerLabel = $ProviderLabel
    } | ConvertTo-Json -Depth 5

    Write-Verbose "POST $url"
    Write-Verbose "Body: $body"

    try {
        $result = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $body -ErrorAction Stop
        Write-Verbose "Invoke-HCSAgentDCT: Log collection request initiated successfully for VM '$VMId'."
        return $result.responseList
    }
    catch {
        Write-Host -ForegroundColor Red "Invoke-HCSAgentDCT: Failed to initiate log collection for VM '$VMId'."
        Write-Host ($_ | Out-String)
        return
    }
}

function Remove-HCSAgentDCT {
    <#
    .SYNOPSIS
        Deletes a DCT log collection entry for an Agent VM in the Horizon next-gen environment.
    .DESCRIPTION
        Removes a previously created Agent DCT (Diagnostic Collection Tool) log collection request
        for a specified VM within a given pool. Prompts for confirmation before proceeding.
        Use -Force to suppress the confirmation prompt.
    .PARAMETER OrgId
        Organization ID. If omitted, derived from the current access token.
    .PARAMETER PoolId
        Pool ID (Template ID) of the target VM. Maps to templateId in the API payload.
    .PARAMETER VMId
        The VM ID/name whose DCT log entry should be deleted.
    .PARAMETER Force
        Skips the confirmation prompt and proceeds with deletion immediately.
    .EXAMPLE
        Remove-HCSAgentDCT -PoolId "6979a53c88c0cd0d8eea7f04" -VMId "sso-proxy-001"
    .EXAMPLE
        # Skip confirmation
        Remove-HCSAgentDCT -PoolId "6979a53c88c0cd0d8eea7f04" -VMId "sso-proxy-001" -Force
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    Param(
        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$OrgId,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [String]$PoolId,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [String]$VMId,

        [Parameter(Mandatory = $false)]
        [Switch]$Force
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
        'Content-Type'  = 'application/json'
    }

    # Check token validity
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using OrgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
        else {
            Write-Host -ForegroundColor Red "OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # Confirmation prompt unless -Force is specified
    if (-not $Force) {
        $confirmation = Read-Host "Are you sure you want to delete the DCT log entry for VM '$VMId' in Pool '$PoolId'? Type 'yes' to confirm"
        if ($confirmation -notmatch '^(yes|y)$') {
            Write-Host "Deletion cancelled."
            return
        }
    }

    $url  = "https://cloud-sg.horizon.omnissa.com/vm-manager/v2/dct"
    $body = @{
        requestList = @(
            @{
                templateId = $PoolId
                vmId       = $VMId
            }
        )
    } | ConvertTo-Json -Depth 5

    Write-Verbose "DELETE $url"
    Write-Verbose "Body: $body"

    try {
        $result = Invoke-RestMethod -Uri $url -Method Delete -Headers $headers -Body $body -ErrorAction Stop
        Write-Verbose "Remove-HCSAgentDCT: DCT log entry for VM '$VMId' deleted successfully."
        return $result.responseList
    }
    catch {
        Write-Host -ForegroundColor Red "Remove-HCSAgentDCT: Failed to delete DCT log entry for VM '$VMId'."
        Write-Host ($_ | Out-String)
        return
    }
}

# -- Activities related --

function Get-HCSAdminActivity {
    <#
    .SYNOPSIS
        Retrieves Admin Activity details for a specific Org.
    .DESCRIPTION
        Retrieves admin activity records from the Horizon Activity Manager for a given organization.
        Defaults to the last 24 hours when no date range is specified.
    .PARAMETER OrgId
        Organization ID. If omitted, derived from the current access token.
    .PARAMETER StartDate
        Optional. Start of the activity window in yyyy-MM-dd format. Defaults to 24 hours ago.
    .PARAMETER EndDate
        Optional. End of the activity window in yyyy-MM-dd format. Defaults to now.
        Cannot be used without -StartDate.
    .EXAMPLE
        Get-HCSAdminActivity
    .EXAMPLE
        Get-HCSAdminActivity -StartDate "2024-11-25" -EndDate "2024-12-01"
    .EXAMPLE
        Get-HCSAdminActivity -StartDate "2024-11-25"
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [String]$OrgId,

        [Parameter(Mandatory = $false)]
        [String]$StartDate,

        [Parameter(Mandatory = $false)]
        [String]$EndDate
    )

    $headers = @{
        'Authorization' = "Bearer $env:HCSAccessToken"
        'Accept'        = 'application/json'
    }

    # Token validation
    $tokenExpiry = (Get-HCSAccessTokenValidity -Token $env:HCSAccessToken).expiryDateTime
    if ((Get-Date).AddMinutes(5) -ge $tokenExpiry) {
        Write-Host -ForegroundColor Yellow "Token expired - renew the token using Get-HCSAccessToken and run the command again"
        return
    }
    Write-Verbose "Token is valid"

    # Derive OrgId from token if not supplied
    if (-not $OrgId) {
        $tokenOrg = Get-HCSTokenContextName
        if ($tokenOrg) {
            Write-Verbose "Using OrgId from token context: $tokenOrg"
            $OrgId = $tokenOrg
        }
        else {
            Write-Host -ForegroundColor Red "Get-HCSAdminActivity: OrgId not provided and could not be derived from token. Provide -OrgId"
            return
        }
    }
    else {
        Write-Verbose "Using provided OrgId: $OrgId"
    }

    # EndDate without StartDate is not allowed
    if ($PSBoundParameters.ContainsKey('EndDate') -and -not $PSBoundParameters.ContainsKey('StartDate')) {
        Write-Host -ForegroundColor Red "Get-HCSAdminActivity: Please provide -StartDate when specifying -EndDate."
        return
    }

    # Parse and validate StartDate
    [datetime]$startDt = [datetime]::MinValue
    if ($PSBoundParameters.ContainsKey('StartDate')) {
        if ($StartDate -notmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') {
            Write-Host -ForegroundColor Red "Get-HCSAdminActivity: StartDate must be in yyyy-MM-dd format (e.g. 2025-08-30)."
            return
        }
        try {
            $startDt = [datetime]::ParseExact($StartDate, 'yyyy-MM-dd', $null)
            Write-Verbose "StartDate: $startDt"
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSAdminActivity: Failed to parse StartDate '$StartDate'."
            return
        }
    }
    else {
        $startDt = (Get-Date).AddHours(-24)
        Write-Verbose "StartDate defaulting to 24 hours ago: $startDt"
    }

    # Parse and validate EndDate
    [datetime]$endDt = [datetime]::MinValue
    if ($PSBoundParameters.ContainsKey('EndDate')) {
        if ($EndDate -notmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') {
            Write-Host -ForegroundColor Red "Get-HCSAdminActivity: EndDate must be in yyyy-MM-dd format (e.g. 2025-08-30)."
            return
        }
        try {
            $endDt = [datetime]::ParseExact($EndDate, 'yyyy-MM-dd', $null)
            Write-Verbose "EndDate: $endDt"
        }
        catch {
            Write-Host -ForegroundColor Red "Get-HCSAdminActivity: Failed to parse EndDate '$EndDate'."
            return
        }
    }
    else {
        $endDt = Get-Date
        Write-Verbose "EndDate defaulting to now: $endDt"
    }

    # Guard: StartDate must be before EndDate
    if ($startDt -ge $endDt) {
        Write-Host -ForegroundColor Red "Get-HCSAdminActivity: StartDate must be earlier than EndDate."
        return
    }

    $startDateFormatted = $startDt.ToString("yyyy-MM-ddTHH:mm:ss.fff")
    $endDateFormatted   = $endDt.ToString("yyyy-MM-ddTHH:mm:ss.fff")
    Write-Verbose "StartDate: $startDateFormatted  EndDate: $endDateFormatted"

    $baseUrl = "https://cloud-sg.horizon.omnissa.com/activity-manager/v1/activities?org_id=$OrgId&start_date=$startDateFormatted&end_date=$endDateFormatted&search=externalParentId%20%24isnull%20true&size=250"

    try {
        Write-Verbose "Base URL: $baseUrl"

        # Fetch page 0 to get total page count
        $firstPage  = Invoke-RestMethod -Uri "$baseUrl&page=0" -Method Get -Headers $headers -ErrorAction Stop
        $totalPages = $firstPage.totalPages
        $allResults = [System.Collections.Generic.List[object]]::new()
        $firstPage.content | ForEach-Object { $allResults.Add($_) }

        Write-Verbose "Total pages: $totalPages, Total elements: $($firstPage.totalElements)"

        # Fetch remaining pages sequentially (PS 5.1 compatible)
        for ($page = 1; $page -lt $totalPages; $page++) {
            Write-Verbose "Fetching page $page of $($totalPages - 1)"
            $paged = Invoke-RestMethod -Uri "$baseUrl&page=$page" -Method Get -Headers $headers -ErrorAction Stop
            $paged.content | ForEach-Object { $allResults.Add($_) }
        }

        if ($allResults.Count -eq 0) {
            Write-Host -ForegroundColor Yellow "Get-HCSAdminActivity: No admin activity records found for the specified criteria."
            return
        }

        return $allResults
    }
    catch {
        Write-Host -ForegroundColor Red "Get-HCSAdminActivity: Error while retrieving admin activities."
        Write-Host ($_ | Out-String)
    }
}




# Export the function
# Pool related
Export-ModuleMember -Function Get-HCSPoolGroup, Get-HCSPool, Get-HCSPoolVM, Remove-HCSVM, Remove-HCSPoolGroup, Remove-HCSPool, New-HCSPoolGroup, New-HCSPool, Set-HCSPool, Set-HCSPoolGroup
# Edge related 
Export-ModuleMember -Function Get-HCSEdge, New-HCSEdge, Remove-HCSEdge,Get-HCSSSOConfig
# UAG releated
Export-ModuleMember -Function Get-HCSUAGDeployment, New-HCSUAGDeployment, Set-HCSEdge, Set-HCSUAGDeployment, Remove-HCSUAGDeployment,Get-HCSUAGCertificateValidation
# ActiveDirectory related
Export-ModuleMember -Function Get-HCSAD
# Provider related
Export-ModuleMember -Function Get-HCSProvider, New-HCSAzureProvider, Remove-HCSAzureProvider, Set-HCSAzureProvider
# IDP Related
Export-ModuleMember -Function Get-HCSIdentityProvider
# User details
Export-ModuleMember -Function Get-HCSUsers, Get-HCSGroups, Get-HCSUserGroups, Get-HCSGroupUsers
# Token related
Export-ModuleMember -Function Get-HCSAccessToken, Get-HCSAccessTokenValidity, Get-HCSTokenContextName
# Multiple pages data retrieval
Export-ModuleMember -Function Get-RetrieveByPage
# Entitlement related
Export-ModuleMember -Function Get-HCSEntitlements, New-HCSEntitlement, Remove-HCSEntitlement, Get-HCSUserDesktopMapping, New-HCSUserDesktopMapping, Remove-HCSUserDesktopMapping
# Individual VM related
Export-ModuleMember -Function Start-HCSVM, Stop-HCSVM, Restart-HCSVM, Remove-HCSVM
# Image related
Export-ModuleMember -Function Get-HCSImages, Get-HCSImageId, Get-HCSImageVersion, Get-HCSImageCopies, Get-HCSImageMarkers, Publish-HCSImage, New-HCSImage, Get-HCSImageResources, Copy-HCSImage, Optimize-HCSImage, Remove-HCSImage, Set-HCSImageMarker, Set-HCSImageAgentMetadata
# Azure/AWS Infra related
Export-ModuleMember -Function Get-HCSNetworks, Get-HCSSubnets, Get-HCSAzureVmSkus, Get-HCSAzureDiskSkus, Get-HCSAzureRegions
# Site related
Export-ModuleMember -Function Get-HCSSite, New-HCSSite, Set-HCSSite
#Datacenter related
Export-ModuleMember -Function Get-HCSDatacenter
#Manual VM related
Export-ModuleMember -Function New-HCSAddVM,Get-HCSManualVMPairingCode
# Sessions related
Export-ModuleMember -Function Get-HCSSessionCount, Get-HCSSession, Get-HCSSessionCountTotal, Stop-HCSUserSession, Get-HCSUserVMAssignment
# Activities related
Export-ModuleMember -Function Get-HCSAdminActivity
# App Volmes
Export-ModuleMember -Function Get-HCSAvApps, Get-HCSAvAppVersions, Get-HCSAvAppShortcuts, Get-HCSAVEntitlements, Remove-HCSAVEntitlement, Get-HCSAVFileShares, Get-HCSAvAppsEntitlements, Get-HCSAvAppsEntitlements
# Apps related
Export-ModuleMember -Function Get-HCSPublishedAppsEntitlements,Get-HCSPublishedApps, Get-HCSApplication, Invoke-HCSApplicationScan, Get-HCSApplicationScanStatus, Confirm-HCSPoolId, New-HCSPreInstalledApplication, Remove-HCSPreInstalledApplication, Get-HCSPoolGroupApplications, Set-HCSPreInstalledApplication, Get-HCSManualApplication
# HelpDesk related
Export-ModuleMember -Function Get-HCSHDEntitlement, Get-HCSHDUserSession, Get-HCSHDUserVM, Get-HCSHDPublishedApps, Get-HCSHDAVApps
# Agent Logs related
Export-ModuleMember -Function Get-HCSAgentDCT, Invoke-HCSAgentDCT, Remove-HCSAgentDCT
# Other exports
Export-ModuleMember -Function Get-HCSAzureRegions