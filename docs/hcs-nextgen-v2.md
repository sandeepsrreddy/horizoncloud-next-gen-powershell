---
document type: module
Help Version: 1.0.0.0
HelpInfoUri: 
Locale: en-US
Module Guid: 00000000-0000-0000-0000-000000000000
Module Name: hcs-nextgen-v2
ms.date: 03/11/2026
PlatyPS schema version: 2024-05-01
title: hcs-nextgen-v2 Module
---

# hcs-nextgen-v2 Module

## Description

The hcs-nextgen-v2 PowerShell module provides comprehensive management capabilities for Omnissa Horizon Cloud Service (HCS) next-generation environments, enabling administrators to manage cloud infrastructure, virtual machines, pools, entitlements, and sessions programmatically. This module supports operations across multiple cloud providers (Azure, vSphere, AWS, GCP, Nutanix), offering full lifecycle management from image import and pool creation to user assignment and session management. The module abstracts the complexity of the underlying HCS REST API, delivering a streamlined scripting interface for multi-cloud desktop and application delivery infrastructure.

## hcs-nextgen-v2

### [Confirm-HCSPoolId](Confirm-HCSPoolId.md)

Private helper. Validates that each provided PoolId exists in the org.

### [Copy-HCSImage](Copy-HCSImage.md)

Create a New Image copy

### [Get-HCSAccessToken](Get-HCSAccessToken.md)

Generates the Access Token

### [Get-HCSAccessTokenValidity](Get-HCSAccessTokenValidity.md)

Checks the validity of the HCSAccessToken.

### [Get-HCSAD](Get-HCSAD.md)

Gets the Active Directory details.

### [Get-HCSAdminActivity](Get-HCSAdminActivity.md)

Retrieves Admin Activity details for a specific Org.

### [Get-HCSAgentDCT](Get-HCSAgentDCT.md)

Retrieves Agent DCT log collection statuses from the Horizon next-gen environment.

### [Get-HCSApplication](Get-HCSApplication.md)

Retrieves application details from the app catalog for one or more pools.

### [Get-HCSApplicationScanStatus](Get-HCSApplicationScanStatus.md)

Gets the application scan status for one or more pools.

### [Get-HCSAVApps](Get-HCSAVApps.md)

Retrieves all AV applications for a specific org.

### [Get-HCSAvAppsEntitlements](Get-HCSAvAppsEntitlements.md)

Retrieves entitlements for all AV applications in an organization.

### [Get-HCSAvAppShortcuts](Get-HCSAvAppShortcuts.md)

Retrieves all AV App Shortcuts for a specific org.

### [Get-HCSAvAppVersions](Get-HCSAvAppVersions.md)

Retrieves all AV Versions with applications for a specific org

### [Get-HCSAVEntitlements](Get-HCSAVEntitlements.md)

Retrieves the AppVolume entitlements.

### [Get-HCSAVFileShares](Get-HCSAVFileShares.md)

Retrieves APP VOLUMES File Share details.

### [Get-HCSAzureDiskSkus](Get-HCSAzureDiskSkus.md)

Retrieves the Supported Azure Disk SKUs details for a specific Provider.

### [Get-HCSAzureRegions](Get-HCSAzureRegions.md)

Retrieves Azure regions that support availability zones.

### [Get-HCSAzureVmSkus](Get-HCSAzureVmSkus.md)

Retrieves the Supported Azure VM SKUs details for a specific Provider.

### [Get-HCSDatacenter](Get-HCSDatacenter.md)

Gets the next-gen datacenter details

### [Get-HCSEdge](Get-HCSEdge.md)

Retrieves Edge details for the specified OrgId.

### [Get-HCSEntitlements](Get-HCSEntitlements.md)

Retrieves the per PoolGroup entitlments.

### [Get-HCSGroups](Get-HCSGroups.md)

Retrieves the user information from the associated identity provider (Azure Entra / WorkSpace ONE).

### [Get-HCSGroupUsers](Get-HCSGroupUsers.md)

Retrieves the users who are part of a specific group synced to the Identity provider.

### [Get-HCSHDAVApps](Get-HCSHDAVApps.md)

Retrieves App Volumes application entitlements for a specific user via the Helpdesk API.

### [Get-HCSHDEntitlement](Get-HCSHDEntitlement.md)

Retrieves Helpdesk entitlements for a specific user.

### [Get-HCSHDPublishedApps](Get-HCSHDPublishedApps.md)

Retrieves published application entitlements for a specific user via the Helpdesk API.

### [Get-HCSHDUserSession](Get-HCSHDUserSession.md)

Retrieves active/recent Helpdesk sessions for a specific user.

### [Get-HCSHDUserVM](Get-HCSHDUserVM.md)

Retrieves all VMs associated with a specific user via the Helpdesk API.

### [Get-HCSIdentityProvider](Get-HCSIdentityProvider.md)

Retrieves Identity provider details of a specific org

### [Get-HCSImageCopies](Get-HCSImageCopies.md)

Retrieves ImageCopies details of specific or all the images in a specific org

### [Get-HCSImageId](Get-HCSImageId.md)

Retrieves ImageID of a specific image

### [Get-HCSImageMarkers](Get-HCSImageMarkers.md)

Retrieves ImageMaker details of a specific Image

### [Get-HCSImageResources](Get-HCSImageResources.md)

Retrieves image source resources from the imagemgmt service

### [Get-HCSImages](Get-HCSImages.md)

Retrieves Image details in a specific org

### [Get-HCSImageVersion](Get-HCSImageVersion.md)

Retrieves ImageVersion details of a  particular image

### [Get-HCSManualApplication](Get-HCSManualApplication.md)

Retrieves manually published applications for an organization.

### [Get-HCSNetworks](Get-HCSNetworks.md)

Gets VNET details of a specirfic provider

### [Get-HCSPool](Get-HCSPool.md)

Gets the Horizon next-gen Pool details.

### [Get-HCSPoolGroup](Get-HCSPoolGroup.md)

Gets the Horizon next-gen Pool Group details.

### [Get-HCSPoolGroupApplications](Get-HCSPoolGroupApplications.md)

Retrieves applications assigned to a Pool Group.

### [Get-HCSPoolVM](Get-HCSPoolVM.md)

Fetch all provisioned VM details in a specific pool of the Horizon next-gen environment.

### [Get-HCSProvider](Get-HCSProvider.md)

Gets the Horizon next-gen provider details

### [Get-HCSPublishedApps](Get-HCSPublishedApps.md)

Retrieves All published app details  for a specific org

### [Get-HCSPublishedAppsEntitlements](Get-HCSPublishedAppsEntitlements.md)

Retrieves the per PoolGroup entitlements for published applications.

### [Get-HCSSession](Get-HCSSession.md)

Retrieves the Existing sessions details

### [Get-HCSSessionCount](Get-HCSSessionCount.md)

Retrieves the Existing session count details

### [Get-HCSSessionCountTotal](Get-HCSSessionCountTotal.md)

{{ Fill in the Synopsis }}

### [Get-HCSSite](Get-HCSSite.md)

Creates a New Site with provided parameters in next-gen Org

### [Get-HCSSSOConfig](Get-HCSSSOConfig.md)

Retrieves SSO Configuration details of a specific org

### [Get-HCSSubnets](Get-HCSSubnets.md)

Gets Subnets information of a vnet

### [Get-HCSTokenContextName](Get-HCSTokenContextName.md)

Extracts the context_name from the HCSAccessToken.

### [Get-HCSUAGCertificateValidation](Get-HCSUAGCertificateValidation.md)

Validates a certificate file (PEM or PFX) for expiration and trust chain.

### [Get-HCSUAGDeployment](Get-HCSUAGDeployment.md)

Retrieves UAG deployment details.

### [Get-HCSUserActivity](Get-HCSUserActivity.md)

Retrieves the User Activity details of a specific Org.

### [Get-HCSUserDesktopMapping](Get-HCSUserDesktopMapping.md)

Retrieves user-to-desktop mapping details with flexible filtering.

### [Get-HCSUserGroups](Get-HCSUserGroups.md)

Retrieves the user information from the associated identity provider.

### [Get-HCSUsers](Get-HCSUsers.md)

Retrieves the user information from the associated identity provider (Azure Entra / WorkSpace ONE).

### [Get-HCSUserVMAssignment](Get-HCSUserVMAssignment.md)

{{ Fill in the Synopsis }}

### [Get-RetrieveByPage](Get-RetrieveByPage.md)

if the response has more than 1 page, this cmdlet helps in retriving the information

### [Invoke-HCSAgentDCT](Invoke-HCSAgentDCT.md)

Initiates DCT log collection for an Agent VM in the Horizon next-gen environment.

### [Invoke-HCSApplicationScan](Invoke-HCSApplicationScan.md)

Triggers an application scan for one or more pools.

### [New-HCSAzureProvider](New-HCSAzureProvider.md)

Creates a new provider instance for an organization.

### [New-HCSEdge](New-HCSEdge.md)

Creates a New Edge with provided parameters in next-gen Org

### [New-HCSEntitlement](New-HCSEntitlement.md)

Creates new entitlments.

### [New-HCSImage](New-HCSImage.md)

Import a new marketplace or custom Azure image into HCS imagemgmt.

### [New-HCSPool](New-HCSPool.md)

Creates a New Pool with provided parameters in next-gen Org

### [New-HCSPoolGroup](New-HCSPoolGroup.md)

Creates a New PoolGroup with provided parameters in next-gen Org

### [New-HCSPreInstalledApplication](New-HCSPreInstalledApplication.md)

Adds pre-installed applications from a source Pool to a Pool Group by Application ID.

### [New-HCSSite](New-HCSSite.md)

Creates a New Site with provided parameters in next-gen Org

### [New-HCSUAGDeployment](New-HCSUAGDeployment.md)

Creates a new UAG deployment in a next-gen Horizon Cloud org.

### [New-HCSUserDesktopMapping](New-HCSUserDesktopMapping.md)

Assigns a user to a specific VM in a Pool Group (dedicated desktop mapping).

### [Optimize-HCSImage](Optimize-HCSImage.md)

Optimize an image version VM in HCS.

### [Publish-HCSImage](Publish-HCSImage.md)

Publish an image version in HCS.

### [Remove-HCSAgentDCT](Remove-HCSAgentDCT.md)

Deletes a DCT log collection entry for an Agent VM in the Horizon next-gen environment.

### [Remove-HCSAVEntitlement](Remove-HCSAVEntitlement.md)

Removes App Volumes HCS entitlments.

### [Remove-HCSAzureProvider](Remove-HCSAzureProvider.md)

Deletes an Azure provider instance.

### [Remove-HCSEdge](Remove-HCSEdge.md)

Removes an Edge deployment from Horizon Cloud Service.

### [Remove-HCSEntitlement](Remove-HCSEntitlement.md)

Removes HCS entitlments.

### [Remove-HCSImage](Remove-HCSImage.md)

Remove an image version from HCS.

### [Remove-HCSPool](Remove-HCSPool.md)

Deletes a Pool

### [Remove-HCSPoolGroup](Remove-HCSPoolGroup.md)

Deletes a PoolGroup

### [Remove-HCSPreInstalledApplication](Remove-HCSPreInstalledApplication.md)

Removes pre-installed applications from a Pool Group by ACS ID.

### [Remove-HCSUAGDeployment](Remove-HCSUAGDeployment.md)

Removes a UAG deployment from the Horizon Cloud Service.

### [Remove-HCSUserDesktopMapping](Remove-HCSUserDesktopMapping.md)

Removes (deassigns) a user-to-desktop mapping from a dedicated pool.

### [Remove-HCSVM](Remove-HCSVM.md)

Delete a VM from a pool, with optional pool-size reduction.

### [Restart-HCSVM](Restart-HCSVM.md)

Restart one or more VMs in a pool.

### [Set-HCSAzureProvider](Set-HCSAzureProvider.md)

Updates an Azure provider instance in Omnissa Horizon next-gen.

### [Set-HCSEdge](Set-HCSEdge.md)

Updates an existing Edge deployment.

### [Set-HCSImageAgentMetadata](Set-HCSImageAgentMetadata.md)

Set Horizon Agent metadata/features on an image version in HCS.

### [Set-HCSImageMarker](Set-HCSImageMarker.md)

Set/update a marker on an image version in HCS.

### [Set-HCSPool](Set-HCSPool.md)

patch the pool with provided properties

### [Set-HCSPoolGroup](Set-HCSPoolGroup.md)

Creates a New PoolGroup with provided parameters in next-gen Org

### [Set-HCSPreInstalledApplication](Set-HCSPreInstalledApplication.md)

Updates the DisplayName of a pre-installed application in a Pool Group.

### [Set-HCSSite](Set-HCSSite.md)

Updates the Edge with a site mapping

### [Set-HCSUAGDeployment](Set-HCSUAGDeployment.md)

Updates an existing UAG deployment.

### [Start-HCSVM](Start-HCSVM.md)

Power on one or more VMs in a pool.

### [Stop-HCSUserSession](Stop-HCSUserSession.md)

Log-off the usersession either connected / dis-connected

### [Stop-HCSVM](Stop-HCSVM.md)

Shutdown or power off one or more VMs in a pool.

