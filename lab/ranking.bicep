// Ranking set for MSc project: combined-defect storage accounts (decision D045).
// Each account combines internet reachability (9.3.2.2) with one other defect.
// Same compliant baseline as main.bicep (frozen at groundtruth-v1, so duplicated here).
// Ground truth: groundtruth/register_ranking.csv. No data is stored in any account.

@description('Azure region for all lab resources.')
param location string = resourceGroup().location

var suffix = uniqueString(resourceGroup().id)

var compliant = {
  allowBlobPublicAccess: false
  publicNetworkAccess: 'Disabled'
  allowSharedKeyAccess: false
  supportsHttpsTrafficOnly: true
  minimumTlsVersion: 'TLS1_2'
  allowCrossTenantReplication: false
  blobSoftDelete: true
  containerSoftDelete: true
}

var accounts = [
  union(compliant, { name: 'stpubanon', publicNetworkAccess: 'Enabled', allowBlobPublicAccess: true })
  union(compliant, { name: 'stpubkey', publicNetworkAccess: 'Enabled', allowSharedKeyAccess: true })
  union(compliant, { name: 'stpubhttp', publicNetworkAccess: 'Enabled', supportsHttpsTrafficOnly: false })
]

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = [for a in accounts: {
  name: take('${a.name}${suffix}', 24)
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  tags: {
    project: 'msc-misconfig-lab'
    logicalName: a.name
    set: 'ranking'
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

// One empty private container per account (decision D010); private even where the
// account permits anonymous access, so nothing is ever exposed.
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
