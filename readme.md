resources
| where type =~ 'microsoft.network/virtualnetworks'
| join kind=leftouter (
    resourcecontainers
    | where type == 'microsoft.resources/subscriptions'
    | project subscriptionId, subName = name
  ) on subscriptionId
| project vnet = name, subName, resourceGroup,
          addressSpace = properties.addressSpace.addressPrefixes
| order by vnet asc
