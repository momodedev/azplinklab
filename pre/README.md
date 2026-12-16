# Technical Pre-flight 自动化：命令速查与落地说明

本包包含：

- `Technical-Preflight.ps1`：只读 Azure 预检脚本；检查订阅上下文、区域、资源提供程序、VM 配额、资源锁、ARM/Bicep validate/what-if、Private Endpoint、Private DNS 区域/A 记录/VNet 链接、DNS 解析和 TCP 端口。
- `preflight.sample.json`：示例配置。复制为 `preflight.json` 后替换真实值。
- 脚本输出：JSON（机器读取）和 CSV（人工审阅）；退出码 `0=通过`、`1=检查失败`、`2=运行环境或配置错误`。

> **安全原则**：预检默认不注册 Provider、不调整配额、不修改 DNS、不删除锁。所有修复通过审批后的 IaC 或专门运维流程实施。

![Technical Pre-flight 自动化流程](images/technical_preflight_automation_flow.jpg)

---

## 1. 今日命令速查

### 1.1 登录和上下文

```powershell
# 交互式登录；CI 应改用 Workload Identity / Managed Identity
Connect-AzAccount
Get-AzContext
Get-AzSubscription | Select-Object Name, Id, State, TenantId
Set-AzContext -SubscriptionId <subscription-id>
Get-AzLocation | Select-Object Location, DisplayName
```

```bash
az login
az account show -o table
az account set --subscription <subscription-id>
az account list-locations -o table
```

### 1.2 Get-AzResourceProvider

```powershell
# 所有 Provider 和注册状态
Get-AzResourceProvider -ListAvailable |
  Select-Object ProviderNamespace, RegistrationState |
  Sort-Object ProviderNamespace

# 单个 Provider
Get-AzResourceProvider -ProviderNamespace Microsoft.Network

# 已注册 Provider
Get-AzResourceProvider -ListAvailable |
  Where-Object RegistrationState -eq 'Registered' |
  Select-Object ProviderNamespace, RegistrationState

# 资源类型、位置与 API 版本
(Get-AzResourceProvider -ProviderNamespace Microsoft.Network).ResourceTypes |
  Select-Object ResourceTypeName, Locations, ApiVersions

# 仅在变更获批且确实需要时注册；不要批量注册全部 Provider
Register-AzResourceProvider -ProviderNamespace Microsoft.Network
```

```bash
az provider list \
  --query "[].{Namespace:namespace,State:registrationState}" -o table

az provider show --namespace Microsoft.Network \
  --query "{Namespace:namespace,State:registrationState,Types:resourceTypes[].resourceType}" -o json

# 仅在获批后执行
az provider register --namespace Microsoft.Network --wait
```

**判断要点**：

- `Registered`：通过。
- `Registering`：不要简单等待所有区域完成；对目标模板运行服务端 validate/what-if，确认目标区域可用。
- `NotRegistered/Unregistered`：硬失败；由具备 `/register/action` 权限的审批流程注册所需 Provider。
- 只注册要使用的 Provider；不应为了“省事”注册全部 Provider。

### 1.3 配额查询

#### VM/vCPU 配额（最常用）

```powershell
Get-AzVMUsage -Location eastus |
  Select-Object @{n='Name';e={$_.Name.LocalizedValue}}, CurrentValue, Limit |
  Sort-Object Name

# 查区域总 vCPU 与某个系列
Get-AzVMUsage -Location eastus |
  Where-Object { $_.Name.LocalizedValue -in @('Total Regional vCPUs','Standard DSv5 Family vCPUs') }
```

```bash
az vm list-usage --location eastus -o table
az vm list-usage --location eastus \
  --query "[?contains(localName.value, 'vCPUs')].{Name:localName.value,Used:currentValue,Limit:limit}" -o table
```

Azure VM 部署同时受 **区域总 vCPU 配额** 与 **VM 系列 vCPU 配额** 约束；任一不足都会失败。配额不等于容量：配额足够仍可能因目标区域/可用区缺少实际 SKU 容量而失败。

#### 通用 Azure Quota

```powershell
# Az.Quota 模块；Scope 必须为完整 ARM 资源标识符
$scope = "/subscriptions/<sub>/providers/Microsoft.Network/locations/eastus"
Get-AzQuotaUsage -Scope $scope
Get-AzQuota -Scope $scope
```

```bash
scope="/subscriptions/<sub>/providers/Microsoft.Network/locations/eastus"
az quota usage list --scope "$scope" -o table
az quota list --scope "$scope" -o table
```

**自动化口径**：不要只设“使用率 < 80%”；还要用 `Headroom = Limit - CurrentValue` 与本次部署的 `RequiredHeadroom` 比较。80% 适合作为预警，`Headroom < RequiredHeadroom` 才是本次部署的硬失败。

### 1.4 Resolve-DnsName

```powershell
# 只查 DNS，避开 LLMNR/NetBIOS；忽略 hosts 文件以获得更纯粹的 DNS 证据
Resolve-DnsName -Name mystorage.blob.core.windows.net -Type A -DnsOnly -NoHostsFile

# 查看 CNAME 链
Resolve-DnsName -Name mystorage.blob.core.windows.net -Type CNAME -DnsOnly -NoHostsFile

# 指定 DNS 服务器
Resolve-DnsName -Name mystorage.blob.core.windows.net -Type A -Server 10.0.0.4 -DnsOnly

# 清缓存后复测（Windows）
Clear-DnsClientCache

# DNS 通过后测试端口
Test-NetConnection mystorage.blob.core.windows.net -Port 443 -InformationLevel Detailed
```

`Resolve-DnsName` 与 `nslookup` 功能类似，但返回对象，更适合 PowerShell 过滤和自动化。脚本优先调用它；在非 Windows 环境不可用时，使用 `.NET System.Net.Dns` 回退并在报告中标识。

### 1.5 Private Endpoint DNS 控制面检查

```powershell
$pe = Get-AzPrivateEndpoint -Name pe-storage-blob -ResourceGroupName rg-network
$pe | Select-Object Name, ProvisioningState, NetworkInterfaces,
  PrivateLinkServiceConnections, ManualPrivateLinkServiceConnections

# 从 PE NIC 取得真实私网 IP
$nicId = $pe.NetworkInterfaces[0].Id
$nicRg = ($nicId -split '/')[4]
$nicName = ($nicId -split '/')[-1]
Get-AzNetworkInterface -ResourceGroupName $nicRg -Name $nicName |
  Select-Object -ExpandProperty IpConfigurations |
  Select-Object Name, PrivateIpAddress

# Private DNS 区域、A 记录和 VNet 链接
Get-AzPrivateDnsZone -ResourceGroupName rg-private-dns -Name privatelink.blob.core.windows.net
Get-AzPrivateDnsRecordSet -ResourceGroupName rg-private-dns \
  -ZoneName privatelink.blob.core.windows.net -RecordType A -Name mystorage
Get-AzPrivateDnsVirtualNetworkLink -ResourceGroupName rg-private-dns \
  -ZoneName privatelink.blob.core.windows.net
```

```bash
az network private-endpoint show -g rg-network -n pe-storage-blob \
  --query "{state:provisioningState,status:privateLinkServiceConnections[0].privateLinkServiceConnectionState.status,nic:networkInterfaces[0].id,customDns:customDnsConfigs}" -o json

az network private-dns record-set a show -g rg-private-dns \
  -z privatelink.blob.core.windows.net -n mystorage -o json

az network private-dns link vnet list -g rg-private-dns \
  -z privatelink.blob.core.windows.net -o table
```

**正确结果链**：

1. 应用仍使用服务的普通 FQDN，例如 `mystorage.blob.core.windows.net`。
2. 从已链接 VNet/混合网络路径查询时，最终 A 记录必须等于 Private Endpoint NIC 的私网 IP。
3. Private Endpoint `ProvisioningState=Succeeded` 且连接状态为 `Approved`。
4. 推荐的 `privatelink.*` Private DNS zone 存在，A 记录不陈旧，查询方所在 VNet 已链接且链接状态完成。
5. DNS 通过后再查路由、NSG、服务防火墙与端口。

**常见失败解释**：

- 返回公网 IP：查询没有使用目标 Private DNS；常见原因是 VNet 未链接或自定义 DNS 未正确转发。
- `NXDOMAIN`：Private DNS zone 截获了整个命名空间，但缺少该资源 A 记录；也可能需要为公共资源启用适当的 public fallback。
- PE 已 `Approved` 但仍连接失败：审批不等于 DNS 正确；继续对比 NIC IP、A 记录、VNet link 和转发路径。
- 混合网络：条件转发应按微软建议转发**公共服务域**，例如 `database.windows.net`，而不是只转发 `privatelink.database.windows.net`。

---

## 2. 运行 Q2 Technical Pre-flight Script

### 2.1 准备

```powershell
Install-Module Az.Accounts,Az.Resources,Az.Compute,Az.Network,Az.PrivateDns -Scope CurrentUser
Copy-Item ./preflight.sample.json ./preflight.json
# 编辑 preflight.json
```

如需通用配额命令，另装：

```powershell
Install-Module Az.Quota -Scope CurrentUser
```

### 2.2 身份

- 本地演练：`Connect-AzAccount`。
- CI：优先使用 Workload Identity Federation 或 Managed Identity；不要把客户端机密写入仓库、JSON 配置或日志。
- 预检身份只授予读取所需权限；部署身份与预检/计划身份分离。
- DNS 检查必须在目标网络路径执行：推荐使用位于 Hub/Spoke VNet 的自托管 Agent，或可通过 VPN/ExpressRoute 正确访问 Private Resolver 的 Agent。

### 2.3 执行

```powershell
pwsh ./Technical-Preflight.ps1 \
  -ConfigPath ./preflight.json \
  -OutputDirectory ./out

# 把 WARN 也当作流水线失败
pwsh ./Technical-Preflight.ps1 \
  -ConfigPath ./preflight.json \
  -OutputDirectory ./out \
  -FailOnWarning
```

`-Stage` 用于把控制面与网络路径检查分开，适合“管理工作站/托管 Agent 不在私网路径上”的场景（同一份配置可用于两个阶段）：

```powershell
# 有 Azure 访问的主机：身份、RBAC、Provider、配额、锁、模板、PE 与 Private DNS 控制面检查；跳过 DNS 解析与 TCP
pwsh ./Technical-Preflight.ps1 -ConfigPath ./preflight.json -OutputDirectory ./out -Stage ControlPlane -FailOnWarning

# 目标网络路径上的主机（本地 Azure Migrate 设备、跳板机或自托管 Agent）：仅 DNS 解析与 TCP；
# 不需要 Az 模块，也不需要登录 Azure，按 dnsChecks[].expectedPrivateIps 比较
pwsh ./Technical-Preflight.ps1 -ConfigPath ./preflight.json -OutputDirectory ./out -Stage Network -FailOnWarning
```

默认 `-Stage All` 与原行为一致。非 All 阶段的报告文件名带阶段名（如 `technical-preflight-network-<时间>.json`），JSON 头部记录 `Stage` 以及执行主机的 IPv4 地址和 DNS 服务器（`ExecutionHost`）。

### 2.4 配置关键字段

| 字段 | 作用 |
|---|---|
| `subscriptionId`, `location` | Azure 范围；ControlPlane/All 阶段必填，Network 阶段可省略。 |
| `resourceGroupName` | 资源组检查和模板 validate/what-if 的范围。 |
| `requiredProviders` | 只列出部署实际需要的 Provider。 |
| `requiredResourceTypes` | 检查资源类型是否存在及目标区域支持性；`global` 类型（如 `Microsoft.Network/privateDnsZones`）视为所有区域可用。 |
| `quotaWarnPercent` | 高使用率预警阈值，默认 80。 |
| `quotaRequirements` | 精确配额名称与本次部署需要的最小余量。 |
| `template` | Bicep/ARM 文件、参数文件、是否运行 what-if、是否允许 Delete。 |
| `dnsChecks` | FQDN、PE、Private DNS zone、A 记录、查询方 VNet、可选端口。 |
| `dnsChecks[].fqdn` | 客户端实际使用的名称。Azure Migrate/Site Recovery 使用门户“Download DNS settings”中的 `*.privatelink.*` 名称；Key Vault、Storage 使用普通 FQDN。 |
| `dnsChecks[].recordSetName` | 可选。省略时按 zone 推导相对名称，支持多级名称（如 `<guid>-agent.myw.disc`）；无法匹配后缀时取第一个标签。 |
| `dnsChecks[].dnsServer` | 可选。用 `Resolve-DnsName -Server` 向指定 DNS 查询（如 DNS Private Resolver 入站终结点或本地 DNS 转发器）；仅用于 DNS 检查，TCP 仍使用主机解析。需要 Windows DnsClient。 |
| `expectedPrivateIps` | 期望的 PE 私网 IP；Network 阶段唯一的比较依据。控制面阶段会与 PE NIC 上该 FQDN 对应的 IP 合并，二者不一致时告警。 |

PE 的期望 IP 按 FQDN 取自 NIC IP 配置（或 customDnsConfigs），因此一个 PE 有多个 FQDN（如 Site Recovery 的 5 个终结点）时，每个名称只与自己的 IP 比较。TCP 检查会记录实际连接的远端 IP：连接到非期望 PE IP（例如公网地址）记为 FAIL，因为端口可达并不代表走了 Private Endpoint。

---

## 3. 建议的 Technical Pre-flight 流水线

### 阶段 A：静态与供应链检查（无 Azure 登录）

1. 锁定 PowerShell、Az 模块、Azure CLI/Bicep 版本。
2. `bicep build`、lint、格式、JSON/参数文件校验。
3. Secret 扫描、依赖/SBOM、脚本签名和哈希。
4. 生成不可变构建产物；后续环境只提升同一产物。

### 阶段 B：控制面只读预检

1. 校验订阅、租户、区域、资源组。
2. 检查所需 Provider 的注册状态和资源类型/区域支持。
3. 检查资源锁；`ReadOnly` 视为硬失败，`CanNotDelete` 至少告警。
4. 运行 `Test-AzResourceGroupDeployment`，让 ARM 服务端预检名称、范围、RBAC、Provider 与 API 版本。
5. 运行 what-if；默认阻断未审批的 `Delete`。

### 阶段 C：配额与容量风险

1. 使用 `Get-AzVMUsage` 同时检查区域总 vCPU 和目标 VM 系列。
2. 对每项配置 `minimumHeadroom`；不要仅依赖使用百分比。
3. 通用网络/服务配额用 Az.Quota 或 `az quota` 插件扩展。
4. 将“配额足够”和“区域/SKU 实际容量”分开记录；容量无法由配额查询保证。

### 阶段 D：网络内 DNS 与连通性

1. 从目标 VNet/混合网络路径执行 `Resolve-DnsName`（`-Stage Network` 可在没有 Az 模块和 Azure 登录的主机上运行）。
2. 比较解析 IP、PE NIC IP 与 Private DNS A 记录，三者必须相交。
3. 校验 PE 已 Approved、zone 名正确、zone group/A 记录存在、VNet link 完成。
4. DNS 通过后测试 TCP 端口，并确认连接落在期望的 PE IP 上；失败再分流到 Route/NSG/Firewall/服务防火墙诊断。
5. 混合网络同时验证本地 DNS 转发路径：对 DNS Private Resolver 入站终结点设置 `dnsServer`。

### 阶段 E：门禁与渐进发布

- 硬失败：Provider 缺失、模板预检失败、配额余量不足、what-if 有未批准删除、PE 未 Approved、DNS/IP 不一致、VNet link 缺失、关键端口失败。
- 告警：Provider 正在注册、配额达到预警阈值、CanNotDelete 锁、未能取得 PE 的权威期望 IP、what-if 命令版本不支持。
- 先在低风险非生产环境执行，再提升到生产；每一级都重跑与环境相关的 Provider、配额、DNS 和 what-if 检查。
- 保存 JSON、CSV、what-if 结果、模板哈希和执行身份信息，形成可审计证据。

### Azure DevOps 示例

```yaml
steps:
- task: AzurePowerShell@5
  displayName: Azure Technical Pre-flight
  inputs:
    azureSubscription: 'sc-wif-preflight-readonly'
    ScriptType: FilePath
    ScriptPath: '$(Build.SourcesDirectory)/Technical-Preflight.ps1'
    ScriptArguments: >
      -ConfigPath $(Build.SourcesDirectory)/preflight.prod.json
      -OutputDirectory $(Build.ArtifactStagingDirectory)/preflight
      -FailOnWarning
    azurePowerShellVersion: LatestVersion
    pwsh: true

- publish: '$(Build.ArtifactStagingDirectory)/preflight'
  artifact: technical-preflight-evidence
  condition: always()
```

生产环境建议把阶段 D 放到有目标 VNet 网络路径的自托管 Agent 池；托管公共 Agent 通常只能验证控制面，不能代表 Private Endpoint 客户端的 DNS 视角。对应做法：托管 Agent 运行 `-Stage ControlPlane`，自托管 Agent（或本地设备）运行 `-Stage Network`，两份报告一起作为证据。

---

## 4. 从 AWS 和 GCP 借鉴的实践

| 外部实践 | 转化到 Azure Technical Pre-flight |
|---|---|
| AWS Service Quotas 同时区分默认值与账户实际 applied value。 | 读取当前订阅/区域的实际配额，不把文档默认值当作可用配额。 |
| AWS 建议采用越来越接近生产的分阶段环境，并把集成/韧性测试放进 CI/CD。 | 预检按 dev → non-prod → prod 逐层执行；环境相关检查每层重跑。 |
| AWS Route 53 Resolver 使用 inbound endpoint 让外部网络查询 VPC 私有 DNS。 | 混合 Azure 使用 DNS Private Resolver inbound endpoint/转发器，并从真实客户端路径验证。 |
| GCP Cloud Quotas 区分速率、分配和并发配额，并展示使用趋势。 | Azure 方案同时保留阈值预警和本次部署所需 headroom；后续增加历史趋势与异常告警。 |
| GCP Cloud DNS 排障先确认查询 VM 在正确网络，再对比默认解析器与指定解析器。 | DNS Gate 必须记录执行 Agent 网络位置、使用的 resolver、解析 IP 与目标 VNet link。 |
| GCP foundation blueprint 将 plan/validate 与 apply 分开，使用分阶段最小权限服务账户和 PR 审批。 | 把 pre-flight/what-if 与 deploy 身份分离；PR 产生计划，审批后才允许 apply；修复不在预检脚本内自动执行。 |

---

## 5. 官方参考

- Azure Resource Providers: https://learn.microsoft.com/azure/azure-resource-manager/management/resource-providers-and-types
- Azure VM vCPU quotas: https://learn.microsoft.com/azure/virtual-machines/quotas
- Az.Quota `Get-AzQuotaUsage`: https://learn.microsoft.com/powershell/module/az.quota/get-azquotausage
- `Resolve-DnsName`: https://learn.microsoft.com/powershell/module/dnsclient/resolve-dnsname
- Azure Private Endpoint DNS integration: https://learn.microsoft.com/azure/private-link/private-endpoint-dns-integration
- Azure Private Endpoint DNS zone values: https://learn.microsoft.com/azure/private-link/private-endpoint-dns
- ARM/Bicep server preflight: https://learn.microsoft.com/azure/azure-resource-manager/bicep/deploy-preflight
- ARM what-if: https://learn.microsoft.com/azure/azure-resource-manager/templates/deploy-what-if
- AWS pre-deployment activities: https://docs.aws.amazon.com/prescriptive-guidance/latest/resilience-lifecycle-framework/pre-deployment.html
- AWS Service Quotas: https://docs.aws.amazon.com/servicequotas/latest/userguide/gs-request-quota.html
- Google Cloud Quotas: https://cloud.google.com/docs/quotas/view-manage
- Google Cloud DNS troubleshooting: https://cloud.google.com/dns/docs/troubleshooting
- Google Cloud deployment methodology: https://cloud.google.com/architecture/blueprints/security-foundations/deployment-methodology


## Azure account / migration RBAC pre-flight extension

The updated version additionally checks selected Azure RBAC operations and role assignments of the *current authenticated account*. Set `requireRbacChecks: true` and populate `rbacChecks` (included in `preflight.sample.json`). Read `RBAC-Migration-Guide.md` for scope, limitations, role matching, and customer onboarding.

Offline mock tests (requires PowerShell 7): `pwsh -NoProfile -File ./Test-RbacPreflight.ps1`. They cover the RBAC evaluation plus the DNS/TCP helpers and a `-Stage Network` run that needs no Azure sign-in. The script has been run live (PowerShell 7.7.1, Az.Accounts 5.5.5, Az.Resources 10.2.3) against an Azure Migrate private-endpoint lab, but RBAC results must still be verified in each customer subscription with the identity that will actually run the migration.
