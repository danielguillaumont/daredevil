// Data collection rule for Daredevil's host-local senses, collected by the Azure Monitor Agent.
//   Security channel                         -> SecurityEvent (stream Microsoft-SecurityEvent)
//   System, Application, Defender Operational,
//   PowerShell Operational, Sysmon Operational -> Event (stream Microsoft-Event)
// Heartbeat (DD-002/DD-012) needs the *volume* of each channel, so these are full-channel
// collections. Narrow the XPath queries if ingestion cost matters more than heartbeat fidelity.

@description('Azure region for the data collection rule.')
param location string

@description('Name of the data collection rule.')
param dcrName string = 'dcr-daredevil-windows-events'

@description('Resource ID of the Log Analytics workspace that receives the events.')
param workspaceResourceId string

@description('Resource IDs of Azure Arc machines to associate with this DCR.')
param machineResourceIds array = []

@description('Resource IDs of Azure VMs (the Azure lab, lab/azure) to associate with this DCR.')
param vmResourceIds array = []

var securityXPath = [
  'Security!*'
]
var eventXPath = [
  'System!*'
  'Application!*[System[(Level=1 or Level=2 or Level=3 or Level=4)]]'
  'Microsoft-Windows-Windows Defender/Operational!*'
  'Microsoft-Windows-PowerShell/Operational!*'
  'Microsoft-Windows-Sysmon/Operational!*'
]

resource dcr 'Microsoft.Insights/dataCollectionRules@2022-06-01' = {
  name: dcrName
  location: location
  kind: 'Windows'
  properties: {
    description: 'Daredevil: Security, System, Application, Defender, PowerShell and Sysmon channels'
    dataSources: {
      windowsEventLogs: [
        {
          name: 'daredevilSecurity'
          streams: [
            'Microsoft-SecurityEvent'
          ]
          xPathQueries: securityXPath
        }
        {
          name: 'daredevilChannels'
          streams: [
            'Microsoft-Event'
          ]
          xPathQueries: eventXPath
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinelWorkspace'
          workspaceResourceId: workspaceResourceId
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-SecurityEvent'
        ]
        destinations: [
          'sentinelWorkspace'
        ]
      }
      {
        streams: [
          'Microsoft-Event'
        ]
        destinations: [
          'sentinelWorkspace'
        ]
      }
    ]
  }
}

// Associations are extension resources on each machine; this module handles Azure Arc
// machines (the Hyper-V lab VMs are onboarded through Arc, see lab/README.md).
resource arcMachines 'Microsoft.HybridCompute/machines@2022-12-27' existing = [for id in machineResourceIds: {
  name: last(split(id, '/'))
}]

resource associations 'Microsoft.Insights/dataCollectionRuleAssociations@2022-06-01' = [for (id, i) in machineResourceIds: {
  name: 'daredevil-${last(split(id, '/'))}'
  scope: arcMachines[i]
  properties: {
    dataCollectionRuleId: dcr.id
    description: 'Daredevil Windows event collection'
  }
}]

resource azureVms 'Microsoft.Compute/virtualMachines@2024-07-01' existing = [for id in vmResourceIds: {
  name: last(split(id, '/'))
}]

resource vmAssociations 'Microsoft.Insights/dataCollectionRuleAssociations@2022-06-01' = [for (id, i) in vmResourceIds: {
  name: 'daredevil-${last(split(id, '/'))}'
  scope: azureVms[i]
  properties: {
    dataCollectionRuleId: dcr.id
    description: 'Daredevil Windows event collection'
  }
}]

output dcrId string = dcr.id
