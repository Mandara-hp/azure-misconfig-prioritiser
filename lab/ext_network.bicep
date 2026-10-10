// Extension lab, network (decisions D064-D065): 5 NSGs, deliberately NOT attached to any subnet
// or network interface, so no resource is exposed. Ground truth: groundtruth/register_ext.csv.
// CIS v6.0.0 7.1 (RDP) and 7.2 (SSH) from the Internet.

@description('Azure region for the NSGs.')
param location string = resourceGroup().location

var nsgs = [
  {
    name: 'nsg-clean'
    rules: [
      { name: 'allow-rdp-internal', priority: 100, protocol: 'Tcp', src: '10.0.0.0/8', port: '3389' }
      { name: 'allow-ssh-internal', priority: 110, protocol: 'Tcp', src: '10.0.0.0/8', port: '22' }
    ]
  }
  { name: 'nsg-rdp', rules: [ { name: 'allow-rdp-any', priority: 100, protocol: 'Tcp', src: '*', port: '3389' } ] }
  { name: 'nsg-rdprange', rules: [ { name: 'allow-rdp-range', priority: 100, protocol: 'Tcp', src: 'Internet', port: '3380-3400' } ] }
  { name: 'nsg-ssh', rules: [ { name: 'allow-ssh-any-proto', priority: 100, protocol: '*', src: '0.0.0.0/0', port: '22' } ] }
]

resource simpleNsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = [for n in nsgs: {
  name: n.name
  location: location
  tags: { project: 'msc-misconfig-lab', logicalName: n.name, set: 'ext' }
  properties: {
    securityRules: [for r in n.rules: {
      name: r.name
      properties: {
        priority: r.priority
        direction: 'Inbound'
        access: 'Allow'
        protocol: r.protocol
        sourceAddressPrefix: r.src
        sourcePortRange: '*'
        destinationAddressPrefix: '*'
        destinationPortRange: r.port
      }
    }]
  }
}]

// Plural-field variant: list of destination ports (CIS audit checks singular and plural fields).
// Azure rejects overlapping source-prefix lists, so a plural source list cannot contain 0.0.0.0/0 (D067).
resource multiNsg 'Microsoft.Network/networkSecurityGroups@2023-11-01' = {
  name: 'nsg-sshmulti'
  location: location
  tags: { project: 'msc-misconfig-lab', logicalName: 'nsg-sshmulti', set: 'ext' }
  properties: {
    securityRules: [
      {
        name: 'allow-https-ssh-lists'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: '0.0.0.0/0'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRanges: [ '443', '22' ]
        }
      }
    ]
  }
}

output simpleNsgNames array = [for (n, i) in nsgs: simpleNsg[i].name]
output multiNsgName string = multiNsg.name
