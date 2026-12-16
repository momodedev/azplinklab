# Azure server migration – Azure account RBAC pre-flight (enhanced candidate)

The enhanced `Technical-Preflight.ps1` adds the `RBAC` category for the **current Azure login / pipeline identity**, not a separate user whose access is being requested. It does **not** grant access, activate PIM, or modify resources. Use a dedicated migration identity and run `Connect-AzAccount` or authenticate the pipeline before invoking the script.

## Configuration

`requireRbacChecks: true` fails the run when no `rbacChecks` are configured. If omitted/false, an empty list produces `SKIP`; do not accept that as migration-ready. Each entry supports:

- `name`: diagnostic label.
- `scope`: the actual destination resource group `/subscriptions/<id>/resourceGroups/<rg>` or a resource ARM ID in the same subscription. **Only for role-name inventory**, `/subscriptions/<id>` is supported. Subscription-only effective-action evaluation is deliberately blocked because the documented Azure Authorization Permissions API endpoint is scoped to a resource group or resource.
- `requiredActions`: concrete Azure control-plane operation names, e.g. `Microsoft.Compute/virtualMachines/write`. These are individually checked against the signed-in identity's permission sets returned by Azure's documented Permissions API (`actions` minus `notActions`).
- `requiredDataActions`: explicit resource data-plane operation names checked against `dataActions` and `notDataActions` at the specified resource or RG scope. Data service network and authentication validation must be separate.
- `expectedRoleNames`: optional any-of role-name gate, for organizational policy. If nonempty, one applicable role name must match. This is **not** a substitute for operation permissions, and does not imply a named role necessarily grants the desired operations. Names are environment/service/version dependent and must be checked against actual Azure role definitions.

The sample has two entries: destination deployment actions in a target resource group and an illustrative Azure Migrate Execute Expert role-name policy at subscription scope. Replace subscription/resource group IDs, required operations and role names after identifying the actual migration scenario and Azure Migrate product flow. Never interpret the sample as universal mandatory rights for VMware, Hyper-V, physical, or agent-based scenarios. `requiredActions` must include every concrete operation needed by the customer's migration stage; a PASS only covers configured operations.

If a policy requires only actions, set `expectedRoleNames` to `[]`. If a policy requires only a named role, use `requiredActions: []` and note that role-name presence does **not** verify exact permissions. For strict validation provide both and review them independently.

## Run

```powershell
Install-Module Az.Accounts,Az.Resources,Az.Compute,Az.Network,Az.PrivateDns -Scope CurrentUser
Connect-AzAccount
Set-AzContext -SubscriptionId '<subscription-id>'
Copy-Item ./preflight.sample.json ./preflight.json
# Edit preflight.json to use the customer's actual scopes/actions, template, and DNS targets.
pwsh ./Technical-Preflight.ps1 -ConfigPath ./preflight.json -OutputDirectory ./out -FailOnWarning
$LASTEXITCODE
```

Results are in timestamped JSON/CSV under `./out`: filter `Category -eq 'RBAC'` to review individual operations and roles. `PASS` means the Azure Permissions API reported the action as allowed at that scope, or a configured role name was found; `FAIL` means missing, unverifiable, or invalid requirement; `WARN` means role inventory could not be listed; `SKIP` means no RBAC items and `requireRbacChecks` is false. Exit codes remain 0/1/2 as in the original tool.

## Security / limits

- A role assignment inventory lookup uses the current Azure ARM token's `oid` claim and `Get-AzRoleAssignment -ExpandPrincipalGroups`. Assignments at an ancestor scope count toward a role requirement, including management-group assignments (the subscription-scoped listing returns only management groups above the subscription). Inherited and group memberships may differ for user identities and service principals, and PIM eligible but inactive roles are not effective. If role inventory cannot be obtained, a configured role-name check FAILs. Some users may lack access to enumerate role assignments.
- Effective action queries use `Invoke-AzRestMethod` with the signed-in Az account, not a stored secret. The script never persists access tokens, but RBAC reports do include an object ID, roles, scopes, and operation names; handle the evidence as customer security data.
- RBAC permissions are **not a test transaction**. Conditional access, ABAC conditions, deny assignments, locks, policy, service-specific API requirements, target resource state, provider registration and data-plane network reachability can still block migration. Do not report end-to-end Azure migration permission success based on this gate alone.
- Azure Migrate has different built-in migration roles and permission sets for Decide/Plan and Execute, and additional source-side VMware/Hyper-V/physical machine credentials or administrative permissions. This script tests only Azure ARM identity rights; it does not inspect hypervisor permissions, Active Directory credentials, OS administrator privileges, replication appliance rights, or target data-plane authentication. Choose rights based on the current Microsoft scenario guide.
- `Test-AzResourceGroupDeployment` and what-if are authorization-sensitive and may require deployment-related permissions even though their purpose is validation; Reader alone may not be sufficient.
- For a full migration gate, validate both the Azure login's rights and the **actual service principal/managed identity that will execute replication/deployment**. A run using an SA's identity says nothing about the deployment identity.
- Subscription-scope operations such as quota increases (`Microsoft.Quota/quotas/write`) are outside `rbacChecks`. In the lab validation, an RG Owner with subscription-level Azure Migrate Owner had zero regional vCPU headroom and could not raise quota (HTTP 403 on `Microsoft.Quota/quotas/read`). Confirm who owns quota requests before the migration window.

## Built-in Azure Migrate roles (for `expectedRoleNames`)

Per [Prepare Azure accounts](https://learn.microsoft.com/en-us/azure/migrate/prepare-azure-accounts?view=migrate): **Azure Migrate Owner** (all phases; creates projects), **Azure Migrate Decide and Plan Expert** (discovery, appliance registration, key generation, assessments; includes the private endpoint and private DNS write/join operations needed when the project uses private endpoint connectivity), and **Azure Migrate Execute Expert** (replication, test migration, migration; assign it in the target resource group too). Registering an appliance also requires the Microsoft Entra **Application Developer** role, which ARM RBAC checks cannot see.

## References

- https://learn.microsoft.com/en-us/azure/migrate/prepare-azure-accounts?view=migrate
- https://learn.microsoft.com/en-us/powershell/module/az.resources/get-azroleassignment
- https://learn.microsoft.com/en-us/rest/api/authorization/permissions/list-for-resource-group?view=rest-authorization-2022-04-01
- https://learn.microsoft.com/en-us/rest/api/authorization/permissions/list-for-resource?view=rest-authorization-2022-04-01
- https://learn.microsoft.com/en-us/azure/role-based-access-control/deny-assignments
- https://learn.microsoft.com/en-us/azure/azure-resource-manager/templates/deploy-what-if
