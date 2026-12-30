# Confirm you are in PowerShell ($PSVersionTable), NOT Bash!
$sub = "95642268-5116-484d-9b88-7dfce8c20ce4"
$rg  = "rg-infra-winmig-apac-v-chengzhiz-poc"   # Or omit -g to target the whole subscription

az account set --subscription $sub

# 1. Discover all Windows Server 2016 Arc machines dynamically
$machines = az rest --method get `
    --url "https://management.azure.com/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.HybridCompute/machines?api-version=2025-01-13" `
    --query "value[?contains(properties.osSku, '2016')].{name:name, id:id, rg:resourceGroup}" -o json | ConvertFrom-Json

Write-Host "Found $($machines.Count) Windows Server 2016 Arc machines."

# 2. Bulk set assessmentMode = ImageDefault (Disabled) in parallel (PowerShell 7)
$machines | ForEach-Object -Parallel {
    $patchBody = '{"properties":{"osProfile":{"windowsConfiguration":{"patchSettings":{"assessmentMode":"ImageDefault"}}}}}'
    az rest --method patch --url "https://management.azure.com$($_.id)?api-version=2025-01-13" --body $patchBody -o none
} -ThrottleLimit 20

# 3. Bulk audit & detach any Maintenance Configuration schedule assignments (if any exist)
$machines | ForEach-Object -Parallel {
    $assigns = az rest --method get `
        --url "https://management.azure.com$($_.id)/providers/Microsoft.Maintenance/configurationAssignments?api-version=2023-09-01-preview" `
        --query "value[].id" -o json | ConvertFrom-Json
    foreach ($aid in $assigns) {
        az rest --method delete --url "https://management.azure.com${aid}?api-version=2023-09-01-preview" -o none
    }
} -ThrottleLimit 20

# 4. Bulk uninstall ONLY existing Update Manager extensions asynchronously (--no-wait)
$machines | ForEach-Object -Parallel {
    $installed = az connectedmachine extension list -g $_.rg --machine-name $_.name `
        --query "[?name=='WindowsPatchExtension' || name=='WindowsOsUpdateExtension' || properties.type=='WindowsPatchExtension' || properties.type=='WindowsOsUpdateExtension'].name" -o json | ConvertFrom-Json
    foreach ($ext in $installed) {
        Write-Host "Removing $ext from $($_.name)..."
        az connectedmachine extension delete -g $_.rg --machine-name $_.name -n $ext --yes --no-wait
    }
} -ThrottleLimit 20