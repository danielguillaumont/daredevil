// Daredevil for Microsoft Sentinel: data collection, analytics rules and the Radar workbook.
//
//   az deployment group what-if -g <rg> -f deploy/main.bicep -p workspaceName=<name>
//   daredevil deploy sentinel --what-if                (offline: regenerate rules + bicep build)
//
// The workspace must already have Microsoft Sentinel enabled unless createWorkspace=true.
// No tenant, subscription or workspace IDs live in this repository: pass them as parameters.

targetScope = 'resourceGroup'

@description('Log Analytics workspace that hosts Microsoft Sentinel.')
param workspaceName string

@description('Create the workspace and enable Sentinel (lab use). Otherwise use an existing one.')
param createWorkspace bool = false

@description('Region for new resources.')
param location string = resourceGroup().location

@description('Azure Arc machine resource IDs to associate with the Windows events DCR.')
param machineResourceIds array = []

@description('Azure VM resource IDs (the Azure lab) to associate with the Windows events DCR.')
param vmResourceIds array = []

@description('Deploy the Daredevil analytics rules.')
param deployRules bool = true

@description('Deploy the Radar v0 workbook.')
param deployWorkbook bool = true

@description('Create analytics rules enabled. Keep false until the lab baseline has 48 h of data.')
param rulesEnabled bool = false

resource newWorkspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' = if (createWorkspace) {
  name: workspaceName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 90
  }
}

resource workspace 'Microsoft.OperationalInsights/workspaces@2022-10-01' existing = {
  name: workspaceName
}
// Resources that use the workspace depend on newWorkspace themselves: a dependsOn on this
// `existing` reference makes Bicep emit the workspace a second time, and ARM rejects the template.

// The solution owns the SecurityEvent table. Onboarding normally installs it, but not on a
// workspace Azure recovered: one deleted in the last 14 days comes back when its name is reused,
// with its old onboarding state and without the solution.
resource sentinelSolution 'Microsoft.OperationsManagement/solutions@2015-11-01-preview' = if (createWorkspace) {
  name: 'SecurityInsights(${workspaceName})'
  location: location
  plan: {
    name: 'SecurityInsights(${workspaceName})'
    publisher: 'Microsoft'
    product: 'OMSGallery/SecurityInsights'
    promotionCode: ''
  }
  properties: {
    workspaceResourceId: workspace.id
  }
  dependsOn: [
    newWorkspace
  ]
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = if (createWorkspace) {
  scope: workspace
  name: 'default'
  properties: {}
  dependsOn: [
    sentinelSolution
  ]
}

module dcr 'modules/dcr-windows-events.bicep' = {
  name: 'daredevil-dcr'
  params: {
    location: location
    workspaceResourceId: workspace.id
    machineResourceIds: machineResourceIds
    vmResourceIds: vmResourceIds
  }
  // The DCR's tables come with Sentinel, a few minutes after onboarding succeeds: on a new
  // workspace the first deployment can still fail with InvalidOutputTable; run it again.
  dependsOn: [
    newWorkspace
    sentinel
  ]
}

module rules 'rules/analytics-rules.bicep' = if (deployRules) {
  name: 'daredevil-analytics-rules'
  params: {
    workspaceName: workspace.name
    enabled: rulesEnabled
  }
  dependsOn: [
    sentinel
  ]
}

resource radarWorkbook 'Microsoft.Insights/workbooks@2022-04-01' = if (deployWorkbook) {
  name: guid(resourceGroup().id, workspaceName, 'daredevil-radar')
  location: location
  kind: 'shared'
  properties: {
    displayName: 'Daredevil Radar (v0)'
    category: 'sentinel'
    sourceId: workspace.id
    serializedData: loadTextContent('workbook/radar.json')
  }
  dependsOn: [
    newWorkspace
  ]
}

output dcrId string = dcr.outputs.dcrId
output ruleCount int = rules.?outputs.ruleCount ?? 0
