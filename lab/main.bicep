// Lab for MSc project: CIS Azure Foundations v6.0.0 storage misconfigurations.
// stclean is fully compliant; every other account breaks exactly one rule.
// Ground truth: groundtruth/register.csv. No data is stored in any account.

@description('Azure region for all lab resources.')
param location string = resourceGroup().location

var suffix = uniqueString(resourceGroup().id)

// Compliant value for every in-scope setting (see groundtruth/rules.csv).
var compliant = {
  allowBlobPublicAccess: false        // 9.3.8
  publicNetworkAccess: 'Disabled'     // 9.3.2.2
  allowSharedKeyAccess: false         // 9.3.1.3
  supportsHttpsTrafficOnly: true      // 9.3.4
  minimumTlsVersion: 'TLS1_2'         // 9.3.6
  allowCrossTenantReplication: false  // 9.3.7
  blobSoftDelete: true                // 9.2.1
  containerSoftDelete: true           // 9.2.2 (fallback rule)
}

var accounts = [
  union(compliant, { name: 'stclean' })
  union(compliant, { name: 'stanon', allowBlobPublicAccess: true })
  union(compliant, { name: 'stpubnet', publicNetworkAccess: 'Enabled' })
  union(compliant, { name: 'stsharedkey', allowSharedKeyAccess: true })
  union(compliant, { name: 'stnohttps', supportsHttpsTrafficOnly: false })
  union(compliant, { name: 'sttls', minimumTlsVersion: 'TLS1_0' })
  union(compliant, { name: 'stxtenant', allowCrossTenantReplication: true })
  union(compliant, { name: 'stnosoft', blobSoftDelete: false })
]

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = [for a in accounts: {
  name: take('${a.name}${suffix}', 24)
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  tags: {
    project: 'msc-misconfig-lab'
    logicalName: a.name
  }
  properties: {
    accessTier: 'Hot'
    allowBlobPublicAccess: a.allowBlobPublicAccess
    publicNetworkAccess: a.publicNetworkAccess
    allowSharedKeyAccess: a.allowSharedKeyAccess
    supportsHttpsTrafficOnly: a.supportsHttpsTrafficOnly
    minimumTlsVersion: a.minimumTlsVersion
    allowCrossTenantReplication: a.allowCrossTenantReplication
    networkAcls: {
      defaultAction: a.publicNetworkAccess == 'Enabled' ? 'Allow' : 'Deny'
      bypass: 'AzureServices'
    }
  }
}]

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = [for (a, i) in accounts: {
  parent: storage[i]
  name: 'default'
  properties: {
    deleteRetentionPolicy: a.blobSoftDelete ? { enabled: true, days: 7 } : { enabled: false }
    containerDeleteRetentionPolicy: a.containerSoftDelete ? { enabled: true, days: 7 } : { enabled: false }
  }
}]

// One empty private container per account so CIS 9.2.x audits apply (decision D010).
resource container 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = [for (a, i) in accounts: {
  parent: blobService[i]
  name: 'lab'
  properties: {
    publicAccess: 'None'
  }
}]

output deployed array = [for (a, i) in accounts: {
  logicalName: a.name
  name: storage[i].name
}]
