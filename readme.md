resources
| where type =~ 'microsoft.network/virtualnetworks' and name =~ 'VNETPRDMGT'
| mv-expand p = properties.virtualNetworkPeerings
| project peeredVnet = tostring(split(p.properties.remoteVirtualNetwork.id, '/')[8]),
          state = tostring(p.properties.peeringState)
| order by peeredVnet asc
