resources
| where type =~ 'microsoft.network/virtualnetworks'
| where name in~ ("vnetprdez","vnetprdia-npal","cmt-20170009-empty","vnetuatie-spt-dnet")
| extend peeringCount = array_length(properties.virtualNetworkPeerings)
| extend peeredTo = tostring(properties.virtualNetworkPeerings)
| extend peeredToMGT = iff(peeredTo contains 'vnetprdmgt', 'YES', 'NO')
| project vnet = name, peeringCount, peeredToMGT, peeredTo
