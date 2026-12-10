"""Generates mainTemplate_l2.json: the "level 2" LOVI CCF connector.

Usage: python3 -I build_template_l2.py <out.json>

It reuses build_template.py (the feeds, tables, DCR, poller settings and alert rule),
then changes how the pollers are created:
  * The template no longer creates the 16 pollers itself.
  * The connector page gets a token textbox and a Connect/Disconnect button.
  * The pollers move into a connections template (contentTemplates, contentKind
    ResourcesDataConnector) that Sentinel deploys when the user selects Connect.
Packaging follows Microsoft's CCF solutions (e.g. Workday, SentinelOne):
connector definition + DataConnector contentTemplate + metadata +
ResourcesDataConnector contentTemplate + contentPackages.
Docs: https://learn.microsoft.com/en-us/azure/sentinel/create-codeless-connector
      https://learn.microsoft.com/en-us/azure/sentinel/data-connector-ui-definitions-reference

Fixes found by testing on 2026-12-09 (not in the docs):
  1. No DCR inside the package: the portal then deploys its own DCR + DCE at Connect, and that DCR got no
     data. The pollers use our lovi-ccf-dce / lovi-ccf-dcr, resolved when this template is deployed.
  2. Pollers re-created under a previously used name sent no data. Every Connect now gives the pollers a
     new random suffix (guidValue = newGuid(), as in Microsoft's SentinelOne connector).
"""
import copy, json, os, runpy, sys

OUT = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))

# Run the level-1 generator, writing its output nowhere, and keep its globals.
_argv = sys.argv
sys.argv = ["build_template.py", os.devnull]
g = runpy.run_path(os.path.join(HERE, "build_template.py"))
sys.argv = _argv

template = g["template"]
FEED_BY_KEY, POLLERS, poller_props = g["FEED_BY_KEY"], g["POLLERS"], g["poller_props"]
PAGED, DEF_ID = g["PAGED"], g["DEF_ID"]

DEF_NAME = "LoviCCFDefinition"
CONN_API = g["API"]["conn"]
CT_API = "2023-04-01-preview"
META_API = "2022-01-01-preview"
OSS_ECOSYSTEMS = ["npm", "PyPI", "Maven", "Go", "RubyGems", "crates.io", "NuGet",
                  "Packagist", "Debian", "Android"]
WS_ID = "resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))"
SOURCE = {"kind": "Solution", "name": "[variables('_solutionName')]", "sourceId": "[variables('_solutionId')]"}
AUTHOR = {"name": "Loginsoft"}
SUPPORT = {"name": "Loginsoft", "tier": "Partner", "link": "https://www.loginsoft.com"}

# ---------- 1. Drop the directly deployed pollers and the token parameter ----------
res = [r for r in template["resources"]
       if r["type"] != "Microsoft.OperationalInsights/workspaces/providers/dataConnectors"]
template["parameters"].pop("loviApiToken")
template["parameters"].pop("ossEcosystems")  # the OSS list is now fixed in the connections template

# ---------- 2. Connector page: token textbox + Connect/Disconnect ----------
definition = next(r for r in res if r["type"].endswith("/dataConnectorDefinitions"))
ui = definition["properties"]["connectorUiConfig"]
ui["instructionSteps"] = [{
    "title": "Connect LOVI to Microsoft Sentinel",
    "description": ("Paste your LOVI access token (the `access` value from `/login/`) and select **Connect**. "
                    "This creates 16 pollers: 6 feeds and 10 open-source ecosystems.\n\n"
                    "The token is valid for 30 days. To renew it: select **Disconnect**, paste the new token, "
                    "then select **Connect**. Data already ingested is kept."),
    "instructions": [
        {"type": "Textbox", "parameters": {"label": "LOVI access token", "placeholder": "Paste the access token",
                                           "type": "password", "name": "apitoken",
                                           "validations": {"required": True}}},
        {"type": "ConnectionToggleButton", "parameters": {"connectLabel": "Connect",
                                                          "disconnectLabel": "Disconnect",
                                                          "name": "connect"}},
    ],
}]

# Alert rule: point to the new renewal steps.
rule = next(r for r in res if r["type"].endswith("/alertRules"))
rule["properties"]["description"] = (
    "One or more LOVI tables received no data in the last 26 hours. The most likely cause is an expired LOVI "
    "access token (valid 30 days). On the LOVI connector page, select Disconnect, paste a new token, then Connect.")


# ---------- 3. Connections template: the pollers, deployed on Connect ----------
def inner_poller(name, props):
    """Turn a level-1 poller into one for the connections template ([[ = evaluated at Connect)."""
    props = copy.deepcopy(props)
    props["connectorDefinitionName"] = DEF_NAME
    props["auth"]["ApiKey"] = "[[parameters('apitoken')]"
    # dcrConfig keeps the level-1 values (our lovi-ccf-dce / lovi-ccf-dcr, resolved at deploy time). See fix 1.
    return {
        # New random suffix per Connect. See fix 2.
        "name": (f"[[concat(parameters('innerWorkspace'),'/Microsoft.SecurityInsights/','{name}-', "
                 f"take(parameters('guidValue'), 8))]"),
        "apiVersion": CONN_API,
        "type": "Microsoft.OperationalInsights/workspaces/providers/dataConnectors",
        "kind": "RestApiPoller",
        "properties": props,
    }


pollers = []
for p in POLLERS:
    f = FEED_BY_KEY[p["feed"]]
    pollers.append(inner_poller(p["name"], poller_props(f, p["path"], p["window"], p["dates"], p["params"],
                                                        p["paging"], p["events"])))
oss = FEED_BY_KEY["LoviOssObserved"]
for eco in OSS_ECOSYSTEMS:
    pollers.append(inner_poller("LoviOss-" + eco.replace(".", "-"),
                                poller_props(oss, "/oss_observed/", 1440, False, None, PAGED, ["$.results"],
                                             query_param_expr={"ecosystem": eco})))

# Safety check: only the dcrConfig values may be resolved by this (outer) deployment.
for pr in pollers:
    props = copy.deepcopy(pr["properties"])
    dcr = props.pop("dcrConfig")
    assert dcr["dataCollectionEndpoint"].startswith("[reference(")
    assert dcr["dataCollectionRuleImmutableId"].startswith("[reference(")
    for s in json.dumps(props).split('"'):
        assert not (s.startswith("[") and not s.startswith("[[")), s

connections_main = {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "[variables('dataConnectorCCPVersion')]",
    "parameters": {
        "guidValue": {"defaultValue": "[[newGuid()]", "type": "securestring"},
        "innerWorkspace": {"defaultValue": "[parameters('workspaceName')]", "type": "securestring"},
        "workspace": {"defaultValue": "[parameters('workspaceName')]", "type": "securestring"},
        "connectorDefinitionName": {"defaultValue": DEF_NAME, "type": "securestring", "minLength": 1},
        "dcrConfig": {"defaultValue": {"dataCollectionEndpoint": "data collection Endpoint",
                                       "dataCollectionRuleImmutableId": "data collection rule immutableId"},
                      "type": "object"},
        "apitoken": {"defaultValue": "-NA-", "type": "securestring", "minLength": 1},
    },
    "variables": {"_dataConnectorContentIdConnections": "[variables('_dataConnectorContentIdConnections')]"},
    "resources": [{
        "name": "[concat(parameters('workspaceName'),'/Microsoft.SecurityInsights/',concat('DataConnector-', variables('_dataConnectorContentIdConnections')))]",
        "apiVersion": META_API,
        "type": "Microsoft.OperationalInsights/workspaces/providers/metadata",
        "properties": {
            "parentId": f"[extensionResourceId({WS_ID}, 'Microsoft.SecurityInsights/dataConnectors', variables('_dataConnectorContentIdConnections'))]",
            "contentId": "[variables('_dataConnectorContentIdConnections')]",
            "kind": "ResourcesDataConnector",
            "version": "[variables('dataConnectorCCPVersion')]",
            "source": SOURCE, "author": AUTHOR, "support": SUPPORT,
        },
    }] + pollers,
}

# ---------- 4. Packaging resources ----------
PKG_DEP = f"[extensionResourceId({WS_ID}, 'Microsoft.SecurityInsights/contentPackages', variables('_solutionId'))]"


def product_id(tag, kind, content_id_var):
    return (f"[concat(take(variables('_solutionId'), 50),'-','{tag}','-', uniqueString(concat("
            f"variables('_solutionId'),'-','{kind}','-',variables('{content_id_var}'),'-', "
            f"variables('dataConnectorCCPVersion'))))]")


def package_fields():
    return {"packageKind": "Solution", "packageVersion": "[variables('_solutionVersion')]",
            "packageName": "[variables('_solutionName')]", "packageId": "[variables('_solutionId')]",
            "contentSchemaVersion": "3.0.0", "version": "[variables('dataConnectorCCPVersion')]"}


definition_metadata = {
    "name": "[concat(parameters('workspaceName'),'/Microsoft.SecurityInsights/',concat('DataConnector-', variables('connectorDefinitionName')))]",
    "apiVersion": META_API,
    "type": "Microsoft.OperationalInsights/workspaces/providers/metadata",
    "dependsOn": [DEF_ID],
    "properties": {
        "parentId": f"[extensionResourceId({WS_ID}, 'Microsoft.SecurityInsights/dataConnectorDefinitions', variables('connectorDefinitionName'))]",
        "contentId": "[variables('connectorDefinitionName')]",
        "kind": "DataConnector",
        "version": "[variables('dataConnectorCCPVersion')]",
        "source": SOURCE, "author": AUTHOR, "support": SUPPORT,
        "dependencies": {"criteria": [{"version": "[variables('dataConnectorCCPVersion')]",
                                       "contentId": "[variables('_dataConnectorContentIdConnections')]",
                                       "kind": "ResourcesDataConnector"}]},
    },
}

# Stored copies (not deployed by this template) for the DataConnector content template, like Microsoft's.
# No DCR copy here. See fix 1.
stored_def = copy.deepcopy(definition)
stored_meta = copy.deepcopy(definition_metadata)
stored_meta.pop("dependsOn")

ct_definition = {
    "type": "Microsoft.OperationalInsights/workspaces/providers/contentTemplates",
    "apiVersion": CT_API,
    "name": "[concat(parameters('workspaceName'),'/Microsoft.SecurityInsights/', variables('dataConnectorTemplateNameConnectorDefinition'), variables('dataConnectorCCPVersion'))]",
    "location": "[parameters('location')]",
    "dependsOn": [PKG_DEP],
    "properties": {
        "contentId": "[variables('connectorDefinitionName')]",
        "displayName": ui["title"],
        "contentKind": "DataConnector",
        "mainTemplate": {
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "contentVersion": "[variables('dataConnectorCCPVersion')]",
            "parameters": {}, "variables": {},
            "resources": [stored_def, stored_meta],
        },
        "contentProductId": product_id("dc", "DataConnector", "connectorDefinitionName"),
        **package_fields(),
    },
}

ct_connections = {
    "type": "Microsoft.OperationalInsights/workspaces/providers/contentTemplates",
    "apiVersion": CT_API,
    "name": "[concat(parameters('workspaceName'),'/Microsoft.SecurityInsights/', variables('dataConnectorTemplateNameConnections'), variables('dataConnectorCCPVersion'))]",
    "location": "[parameters('location')]",
    "dependsOn": [PKG_DEP, g["DCE_ID"], g["DCR_ID"]],  # pollers reference() the DCE and DCR
    "properties": {
        "contentId": "[variables('_dataConnectorContentIdConnections')]",
        "displayName": ui["title"],
        "contentKind": "ResourcesDataConnector",
        "mainTemplate": connections_main,
        "contentProductId": product_id("rdc", "ResourcesDataConnector", "_dataConnectorContentIdConnections"),
        **package_fields(),
    },
}

package = {
    "type": "Microsoft.OperationalInsights/workspaces/providers/contentPackages",
    "apiVersion": CT_API,
    "name": "[concat(parameters('workspaceName'),'/Microsoft.SecurityInsights/', variables('_solutionId'))]",
    "location": "[parameters('location')]",
    "properties": {
        "version": "[variables('_solutionVersion')]",
        "kind": "Solution",
        "contentSchemaVersion": "3.0.0",
        "displayName": "LOVI Vulnerability Intelligence",
        "publisherDisplayName": "Loginsoft",
        "descriptionHtml": "<p>LOVI vulnerability intelligence feeds for Microsoft Sentinel (Codeless Connector Framework, proof of concept).</p>",
        "contentKind": "Solution",
        "contentProductId": "[variables('_solutioncontentProductId')]",
        "id": "[variables('_solutioncontentProductId')]",
        "contentId": "[variables('_solutionId')]",
        "parentId": "[variables('_solutionId')]",
        "source": SOURCE, "author": AUTHOR, "support": SUPPORT,
        "dependencies": {"operator": "AND", "criteria": [{
            "kind": "DataConnector",
            "contentId": "[variables('_dataConnectorContentIdConnections')]",
            "version": "[variables('dataConnectorCCPVersion')]"}]},
        "providers": ["Loginsoft"],
        "categories": {"domains": ["Security - Threat Intelligence"]},
    },
}

template["resources"] = res + [package, ct_definition, definition_metadata, ct_connections]
template["variables"].update({
    "_solutionName": "LOVI Vulnerability Intelligence",
    "_solutionVersion": "3.0.0",          # Microsoft: must be 3.0.0 or above
    "_solutionId": "loginsoft.lovi-sentinel-ccf",
    "dataConnectorCCPVersion": "3.0.0",
    "_dataConnectorContentIdConnections": "LoviCCFDefinitionConnections",
    "dataConnectorTemplateNameConnectorDefinition": "[concat(parameters('workspaceName'),'-dc-',uniquestring(variables('connectorDefinitionName')))]",
    "dataConnectorTemplateNameConnections": "[concat(parameters('workspaceName'),'-dc-',uniquestring(variables('_dataConnectorContentIdConnections')))]",
    "_solutioncontentProductId": "[concat(take(variables('_solutionId'),50),'-','sl','-', uniqueString(concat(variables('_solutionId'),'-','Solution','-',variables('_solutionId'),'-', variables('_solutionVersion'))))]",
})
template["metadata"]["description"] = ("LOVI vulnerability intelligence → Microsoft Sentinel (Codeless Connector "
                                       "Framework, level 2: connect from the Data connectors page).")

with open(OUT, "w") as fh:
    json.dump(template, fh, indent=2, ensure_ascii=False)
print("resources:", len(template["resources"]), "| pollers in connections template:", len(pollers))
