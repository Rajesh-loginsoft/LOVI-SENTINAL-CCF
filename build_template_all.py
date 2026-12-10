"""Generates mainTemplate_all.json: everything for LOVI in Microsoft Sentinel, in one template.

Usage: python3 -I build_template_all.py mainTemplate_all.json

One "Deploy a custom template" creates, in order:
  1. connector     - the level-2 CCF connector (build_template_l2.py): tables, DCE/DCR, connector
                     page with Connect button, "no data in 26 hours" rule, Content hub package.
  2. tokenRenewal  - Key Vault for the LOVI login + Logic App that renews the token weekly (tokenRenewal.json).
  3. enrichment    - incident enrichment playbook (lovi-enrichment-playbook.json).
  4. automation    - (optional) automation rule that runs the playbook on every new incident, and the
                     role Sentinel needs to run it. Created only when sentinelServicePrincipalObjectId is set.

Each part is a nested deployment with its own parameters ("inner" scope), so the source
templates are used unchanged. Re-run this script after changing any of them.
"""
import json, os, runpy, sys

OUT = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    with open(os.path.join(HERE, name)) as fh:
        return json.load(fh)


# Level-2 connector template, built in memory.
_argv = sys.argv
sys.argv = ["build_template_l2.py", os.devnull]
connector = runpy.run_path(os.path.join(HERE, "build_template_l2.py"))["template"]
sys.argv = _argv

renewal = load("tokenRenewal.json")
playbook = load("lovi-enrichment-playbook.json")

DEPLOY_API = "2022-09-01"
SENTINEL_AUTOMATION_CONTRIBUTOR = "f4c81013-99ee-4d62-a7ee-b3f1f648599a"


def nested(name, template, params, depends=()):
    return {
        "type": "Microsoft.Resources/deployments",
        "apiVersion": DEPLOY_API,
        "name": name,
        "dependsOn": [f"[resourceId('Microsoft.Resources/deployments', '{d}')]" for d in depends],
        "properties": {
            "mode": "Incremental",
            "expressionEvaluationOptions": {"scope": "inner"},
            "parameters": {k: {"value": v} for k, v in params.items()},
            "template": template,
        },
    }


common = {"workspaceName": "[parameters('workspaceName')]", "location": "[parameters('location')]"}

resources = [
    nested("lovi-connector", connector, {**common, "retentionInDays": "[parameters('retentionInDays')]"}),
    nested("lovi-token-renewal", renewal, {
        **common,
        "adminObjectId": "[parameters('adminObjectId')]",
        "keyVaultName": "[parameters('keyVaultName')]",
        "firstRunTime": "[parameters('firstRunTime')]",
    }, depends=["lovi-connector"]),
    nested("lovi-enrichment", playbook, {
        **common,
        "keyVaultName": "[parameters('keyVaultName')]",
        "playbookName": "[parameters('playbookName')]",
    }, depends=["lovi-token-renewal"]),
]

# Automation rule + the role Sentinel needs to run playbooks in this resource group.
automation = {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "parameters": {
        "workspaceName": {"type": "string"},
        "playbookName": {"type": "string"},
        "sentinelServicePrincipalObjectId": {"type": "string"},
    },
    "variables": {
        "role": SENTINEL_AUTOMATION_CONTRIBUTOR,
        "playbookId": "[resourceId('Microsoft.Logic/workflows', parameters('playbookName'))]",
        "ruleId": "[guid(resourceGroup().id, parameters('workspaceName'), 'lovi-enrichment-automation')]",
    },
    "resources": [
        {
            "type": "Microsoft.Authorization/roleAssignments",
            "apiVersion": "2022-04-01",
            "name": "[guid(resourceGroup().id, parameters('sentinelServicePrincipalObjectId'), variables('role'))]",
            "properties": {
                "roleDefinitionId": "[subscriptionResourceId('Microsoft.Authorization/roleDefinitions', variables('role'))]",
                "principalId": "[parameters('sentinelServicePrincipalObjectId')]",
                "principalType": "ServicePrincipal",
                "description": "Lets Microsoft Sentinel run playbooks in this resource group (automation rules).",
            },
        },
        {
            "type": "Microsoft.OperationalInsights/workspaces/providers/automationRules",
            "apiVersion": "2023-02-01",
            "name": "[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', variables('ruleId'))]",
            "dependsOn": ["[resourceId('Microsoft.Authorization/roleAssignments', guid(resourceGroup().id, parameters('sentinelServicePrincipalObjectId'), variables('role')))]"],
            "properties": {
                "displayName": "LOVI: enrich new incidents",
                "order": 100,
                "triggeringLogic": {"isEnabled": True, "triggersOn": "Incidents", "triggersWhen": "Created",
                                    "conditions": []},
                "actions": [{"order": 1, "actionType": "RunPlaybook",
                             "actionConfiguration": {"tenantId": "[subscription().tenantId]",
                                                     "logicAppResourceId": "[variables('playbookId')]"}}],
            },
        },
    ],
}
auto = nested("lovi-automation", automation, {
    "workspaceName": "[parameters('workspaceName')]",
    "playbookName": "[parameters('playbookName')]",
    "sentinelServicePrincipalObjectId": "[parameters('sentinelServicePrincipalObjectId')]",
}, depends=["lovi-enrichment"])
auto["condition"] = "[not(empty(parameters('sentinelServicePrincipalObjectId')))]"
resources.append(auto)

template = {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "metadata": {"description": ("LOVI for Microsoft Sentinel, all in one: CCF connector, weekly token renewal, "
                                 "incident enrichment playbook and (optional) automation rule.")},
    "parameters": {
        "workspaceName": {"type": "string", "metadata": {
            "description": "Log Analytics workspace with Microsoft Sentinel. Deploy into that workspace's resource group."}},
        "location": {"type": "string", "defaultValue": "[resourceGroup().location]"},
        "retentionInDays": {"type": "int", "defaultValue": 90, "minValue": 4, "maxValue": 730},
        "adminObjectId": {"type": "string", "metadata": {
            "description": "Your Microsoft Entra object ID, so you can add the LOVI secrets. Cloud Shell: az ad signed-in-user show --query id -o tsv"}},
        "keyVaultName": {"type": "string", "defaultValue": "[concat('lovi-kv-', uniqueString(resourceGroup().id))]",
                         "maxLength": 24},
        "playbookName": {"type": "string", "defaultValue": "lovi-incident-enrichment"},
        "sentinelServicePrincipalObjectId": {"type": "string", "defaultValue": "", "metadata": {
            "description": ("Optional. Object ID of the 'Azure Security Insights' app in your tenant. If set, an automation rule "
                            "runs the enrichment playbook on every new incident. Cloud Shell: "
                            "az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv")}},
        "firstRunTime": {"type": "string", "defaultValue": "[dateTimeAdd(utcNow(), 'PT1H')]", "metadata": {
            "description": "First token renewal run (UTC); then weekly."}},
    },
    "resources": resources,
    "outputs": {
        "keyVaultName": {"type": "string", "value": "[parameters('keyVaultName')]"},
        "playbookName": {"type": "string", "value": "[parameters('playbookName')]"},
    },
}

with open(OUT, "w") as fh:
    json.dump(template, fh, indent=2, ensure_ascii=False)
print("nested deployments:", len(resources))
