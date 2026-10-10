// Extension lab, IAM (decisions D064-D065): 3 custom role DEFINITIONS at subscription scope.
// None is ever assigned, so no identity gains any permission. Subscription scope means
// resource-group deletion does NOT remove them: delete explicitly after testing (ethics P196836).
// Ground truth: groundtruth/register_ext.csv. CIS v6.0.0 5.4.
targetScope = 'subscription'

var roles = [
  { name: 'lab-role-wildcard', actions: [ '*' ] }
  { name: 'lab-role-readonly', actions: [ 'Microsoft.Storage/storageAccounts/read' ] }
  { name: 'lab-role-storagewild', actions: [ 'Microsoft.Storage/*' ] }
]

resource role 'Microsoft.Authorization/roleDefinitions@2022-04-01' = [for r in roles: {
  name: guid(subscription().id, 'msc-misconfig-lab', r.name)
  properties: {
    roleName: r.name
    description: 'MSc misconfiguration lab (ethics P196836). Never assigned. Delete after testing.'
    type: 'customRole'
    permissions: [ { actions: r.actions, notActions: [] } ]
    assignableScopes: [ subscription().id ]
  }
}]

output roleNames array = [for (r, i) in roles: r.name]
