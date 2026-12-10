"""Generates mainTemplate.json for the LOVI Sentinel CCF connector."""
import json, sys

OUT = sys.argv[1]
BASE = "https://api.loginsoft.com/vi/client/v1"

# ---------- per-feed definitions ----------
# input: raw LOVI field -> DCR input stream type
# output: final table column -> type
# transform: KQL after `source`
FEEDS = [
    dict(
        key="LoviLiveIntel", table="LoviLiveIntel_CL",
        input={"cve_id": "string", "ips": "dynamic", "count": "int", "last_seen": "string",
               "is_cisa": "boolean", "is_oss": "boolean", "description": "string", "title": "string"},
        output={"CveId": "string", "Title": "string", "Description": "string", "Ips": "dynamic",
                "IpCount": "int", "LastSeen": "datetime", "IsCisa": "boolean", "IsOss": "boolean"},
        transform=("source | extend TimeGenerated = now(), CveId = tostring(cve_id), Title = tostring(title), "
                   "Description = tostring(description), Ips = ips, IpCount = toint(['count']), "
                   "LastSeen = todatetime(last_seen), IsCisa = tobool(is_cisa), IsOss = tobool(is_oss)"),
    ),
    dict(
        key="LoviCisaKev", table="LoviCisaKev_CL",
        input={"cve_id": "string", "cve_title": "string", "cve_description": "string", "vendor_project": "string",
               "product": "string", "vulnerability_name": "string", "date_added": "string",
               "due_date": "string", "cvss": "string"},
        output={"CveId": "string", "Title": "string", "Description": "string", "VendorProject": "string",
                "Product": "string", "VulnerabilityName": "string", "DateAdded": "datetime",
                "DueDate": "datetime", "Cvss": "real"},
        transform=("source | extend TimeGenerated = now(), CveId = tostring(cve_id), Title = tostring(cve_title), "
                   "Description = tostring(cve_description), VendorProject = tostring(vendor_project), "
                   "Product = tostring(product), VulnerabilityName = tostring(vulnerability_name), "
                   "DateAdded = todatetime(date_added), DueDate = todatetime(due_date), Cvss = toreal(cvss)"),
    ),
    dict(
        key="LoviMalwareTimeline", table="LoviMalwareTimeline_CL",
        input={"cve_released": "int", "identified_adversaries": "int", "observed_threat_actors": "dynamic",
               "observed_malwares": "dynamic", "date_observed": "dynamic"},
        output={"CveReleased": "int", "IdentifiedAdversaries": "int", "ThreatActors": "dynamic",
                "Malware": "dynamic", "DatesObserved": "dynamic"},
        transform=("source | extend TimeGenerated = now(), CveReleased = toint(cve_released), "
                   "IdentifiedAdversaries = toint(identified_adversaries), ThreatActors = observed_threat_actors, "
                   "Malware = observed_malwares, DatesObserved = date_observed"),
    ),
    dict(
        key="LoviEmerging", table="LoviEmerging_CL",
        input={"cve_id": "string", "twitter": "dynamic", "external_links": "dynamic", "count": "int",
               "publish_status": "boolean", "description": "string", "title": "string", "threat_score": "int",
               "threat_score_auto": "int", "created_at": "string", "updated_at": "string",
               "cisa_status": "boolean", "is_oss": "boolean", "is_ics": "boolean",
               "epss_percentile": "real", "epss": "real", "pre_nvd": "boolean"},
        output={"CveId": "string", "Title": "string", "Description": "string", "MentionCount": "int",
                "TwitterCount": "int", "ExternalLinks": "dynamic", "ThreatScore": "int", "ThreatScoreAuto": "int",
                "Epss": "real", "EpssPercentile": "real", "IsCisa": "boolean", "IsOss": "boolean",
                "IsIcs": "boolean", "PreNvd": "boolean", "PublishStatus": "boolean",
                "CreatedAt": "datetime", "UpdatedAt": "datetime"},
        transform=("source | extend TimeGenerated = now(), CveId = tostring(cve_id), Title = tostring(title), "
                   "Description = tostring(description), MentionCount = toint(['count']), "
                   "TwitterCount = toint(array_length(twitter)), ExternalLinks = external_links, "
                   "ThreatScore = toint(threat_score), ThreatScoreAuto = toint(threat_score_auto), "
                   "Epss = toreal(epss), EpssPercentile = toreal(epss_percentile), IsCisa = tobool(cisa_status), "
                   "IsOss = tobool(is_oss), IsIcs = tobool(is_ics), PreNvd = tobool(pre_nvd), "
                   "PublishStatus = tobool(publish_status), CreatedAt = todatetime(created_at), "
                   "UpdatedAt = todatetime(updated_at)"),
    ),
    dict(
        key="LoviCves", table="LoviCves_CL",
        input={"cve_id": "string", "cve_published_date": "string", "cve_last_modified": "string",
               "title": "string", "description": "string", "cvss_v3": "string", "cvss_v2": "string",
               "epss": "real", "threat_score_auto": "int", "is_disputed": "boolean", "is_rejected": "boolean",
               "is_reserved": "boolean", "cwe": "dynamic", "cpe": "dynamic"},
        output={"CveId": "string", "Title": "string", "Description": "string", "PublishedDate": "datetime",
                "LastModified": "datetime", "CvssV3": "real", "CvssV2": "real", "Epss": "real",
                "ThreatScoreAuto": "int", "IsDisputed": "boolean", "IsRejected": "boolean",
                "IsReserved": "boolean", "Cwe": "dynamic", "Cpe": "dynamic"},
        transform=("source | extend TimeGenerated = now(), CveId = tostring(cve_id), Title = tostring(title), "
                   "Description = tostring(description), PublishedDate = todatetime(cve_published_date), "
                   "LastModified = todatetime(cve_last_modified), CvssV3 = toreal(cvss_v3), "
                   "CvssV2 = toreal(cvss_v2), Epss = toreal(epss), ThreatScoreAuto = toint(threat_score_auto), "
                   "IsDisputed = tobool(is_disputed), IsRejected = tobool(is_rejected), "
                   "IsReserved = tobool(is_reserved), Cwe = cwe, Cpe = cpe"),
    ),
    dict(
        key="LoviAdvisoryReserved", table="LoviAdvisoryReserved_CL",
        input={"cve_id": "string", "links": "dynamic", "date_observed": "string",
               "title": "string", "description": "string"},
        output={"CveId": "string", "DateObserved": "datetime", "Title": "string",
                "Description": "string", "Links": "dynamic"},
        transform=("source | extend TimeGenerated = now(), CveId = tostring(cve_id), "
                   "DateObserved = todatetime(date_observed), Title = tostring(title), "
                   "Description = tostring(description), Links = links"),
    ),
    dict(
        key="LoviOssObserved", table="LoviOssObserved_CL",
        # `links` is deliberately NOT declared: it can exceed 64 KB per record.
        input={"alternate_id": "string", "cve_id": "string", "ecosystem": "string", "package": "string",
               "severity": "string", "exploit": "dynamic", "malware": "dynamic", "count": "int",
               "cve": "dynamic", "is_published": "boolean", "osv_published": "string",
               "osv_modified": "string", "latest_tweet_date": "string"},
        output={"CveId": "string", "AlternateId": "string", "Ecosystem": "string", "Package": "string",
                "Severity": "string", "ExploitAvailable": "boolean", "ExploitUrls": "dynamic",
                "KnownMalware": "boolean", "ThreatEvidence": "dynamic", "MentionCount": "int", "Epss": "real",
                "CvePublished": "datetime", "CveLastModified": "datetime", "Title": "string",
                "Description": "string", "IsPublished": "boolean", "OsvPublished": "datetime",
                "OsvModified": "datetime", "LatestMention": "datetime"},
        transform=("source | extend TimeGenerated = now(), CveId = tostring(cve_id), "
                   "AlternateId = tostring(alternate_id), Ecosystem = tostring(ecosystem), "
                   "Package = tostring(package), Severity = tostring(severity), "
                   "ExploitAvailable = tobool(exploit.is_exploit_available), ExploitUrls = exploit.exploit_url, "
                   "KnownMalware = tobool(malware.is_known_malware_associated), "
                   "ThreatEvidence = malware.threat_evidence, MentionCount = toint(['count']), "
                   "Epss = toreal(cve.epss), CvePublished = todatetime(cve.cve_published_date), "
                   "CveLastModified = todatetime(cve.cve_last_modified), Title = tostring(cve.cve_vul_title), "
                   "Description = tostring(cve.cve_vul_description), IsPublished = tobool(is_published), "
                   "OsvPublished = todatetime(osv_published), OsvModified = todatetime(osv_modified), "
                   "LatestMention = todatetime(latest_tweet_date)"),
    ),
]

import re
for f in FEEDS:
    # Quote every raw LOVI field as ['name']: names like `title` are reserved in the
    # DCR transform parser and fail to compile when bare.
    for name in sorted(f["input"], key=len, reverse=True):
        f["transform"] = re.sub(r"(?<![\w.'\[])" + re.escape(name) + r"\b(?!')", f"['{name}']", f["transform"])
    cols = ["TimeGenerated"] + list(f["output"])
    f["transform"] += " | project " + ", ".join(cols)

# ---------- pollers (except OSS, which uses a copy loop) ----------
PAGED = {"pagingType": "LinkHeader", "linkHeaderTokenJsonPath": "$.next"}
POLLERS = [
    dict(name="LoviLiveIntelPoller", feed="LoviLiveIntel", path="/live_intel_cti/", window=1440,
         dates=True, params={}, paging=PAGED, events=["$.results"]),
    dict(name="LoviCisaKevPoller", feed="LoviCisaKev", path="/cisa/", window=1440,
         dates=False, params={"page_size": "100"}, paging=PAGED, events=["$.results"]),
    dict(name="LoviMalwareTimelinePoller", feed="LoviMalwareTimeline", path="/malware_timeline/", window=1440,
         dates=False, params={"days": "1"}, paging=None, events=["$"]),
    dict(name="LoviEmergingPoller", feed="LoviEmerging", path="/emerging/", window=360,
         dates=False, params={}, paging=PAGED, events=["$.results"]),
    dict(name="LoviCvesPoller", feed="LoviCves", path="/cves/general/", window=1440,
         dates=True, params={}, paging=PAGED, events=["$.results"]),
    dict(name="LoviAdvisoryReservedPoller", feed="LoviAdvisoryReserved", path="/advisory_reserved/", window=1440,
         dates=False, params={}, paging=PAGED, events=["$.results"]),
]

FEED_BY_KEY = {f["key"]: f for f in FEEDS}
API = {"dce": "2022-06-01", "dcr": "2022-06-01", "tables": "2022-10-01",
       "def": "2022-09-01-preview", "conn": "2023-02-01-preview", "rule": "2023-02-01"}

DCE_ID = "[resourceId('Microsoft.Insights/dataCollectionEndpoints', variables('dceName'))]"
DCR_ID = "[resourceId('Microsoft.Insights/dataCollectionRules', variables('dcrName'))]"
DEF_ID = ("[resourceId('Microsoft.OperationalInsights/workspaces/providers/dataConnectorDefinitions', "
          "parameters('workspaceName'), 'Microsoft.SecurityInsights', variables('connectorDefinitionName'))]")


def table_id(t):
    return f"[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspaceName'), '{t}')]"


def poller_props(feed, path, window, dates, params, paging, events, query_param_expr=None):
    req = {
        "apiEndpoint": BASE + path,
        "httpMethod": "Get",
        "queryWindowInMin": window,
        "rateLimitQPS": 2,
        "retryCount": 3,
        "timeoutInSeconds": 120,
        # Our own `baggage` replaces the one Azure adds on the connectivity check; Azure's value
        # contains "charset=utf-8", which crashes LOVI's sentry-sdk 1.9.0 (split("=")) with a 500.
        "headers": {"Accept": "application/json", "User-Agent": "Microsoft-Sentinel-LOVI-CCF",
                    "baggage": "source=sentinel"},
    }
    if dates:
        req.update({"queryTimeFormat": "yyyy-MM-dd", "startTimeAttributeName": "start_date",
                    "endTimeAttributeName": "end_date"})
    if query_param_expr:
        req["queryParameters"] = query_param_expr
    elif params:
        req["queryParameters"] = params
    props = {
        "connectorDefinitionName": "[variables('connectorDefinitionName')]",
        "dataType": feed["table"],
        "dcrConfig": {
            "streamName": f"Custom-{feed['key']}",
            "dataCollectionEndpoint": f"[reference({DCE_ID[1:-1]}, '{API['dce']}').logsIngestion.endpoint]",
            "dataCollectionRuleImmutableId": f"[reference({DCR_ID[1:-1]}, '{API['dcr']}').immutableId]",
        },
        "auth": {"type": "APIKey", "ApiKey": "[parameters('loviApiToken')]",
                 "ApiKeyName": "Authorization", "ApiKeyIdentifier": "Bearer"},
        "request": req,
        "response": {"eventsJsonPaths": events, "format": "json"},
    }
    if paging:
        props["paging"] = paging
    return props


resources = []

# DCE
resources.append({
    "type": "Microsoft.Insights/dataCollectionEndpoints", "apiVersion": API["dce"],
    "name": "[variables('dceName')]", "location": "[parameters('location')]",
    "properties": {"networkAcls": {"publicNetworkAccess": "Enabled"}},
})

# Tables
for f in FEEDS:
    resources.append({
        "type": "Microsoft.OperationalInsights/workspaces/tables", "apiVersion": API["tables"],
        "name": f"[concat(parameters('workspaceName'), '/{f['table']}')]",
        "properties": {
            "plan": "Analytics",
            "retentionInDays": "[parameters('retentionInDays')]",
            "schema": {"name": f["table"],
                       "columns": [{"name": "TimeGenerated", "type": "datetime"}] +
                                  [{"name": k, "type": v} for k, v in f["output"].items()]},
        },
    })

# DCR
resources.append({
    "type": "Microsoft.Insights/dataCollectionRules", "apiVersion": API["dcr"],
    "name": "[variables('dcrName')]", "location": "[parameters('location')]",
    "dependsOn": [DCE_ID] + [table_id(f["table"]) for f in FEEDS],
    "properties": {
        "dataCollectionEndpointId": DCE_ID,
        "streamDeclarations": {
            f"Custom-{f['key']}": {"columns": [{"name": k, "type": v} for k, v in f["input"].items()]}
            for f in FEEDS
        },
        "destinations": {"logAnalytics": [{
            "workspaceResourceId": "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
            "name": "loviWorkspace"}]},
        "dataFlows": [{
            "streams": [f"Custom-{f['key']}"], "destinations": ["loviWorkspace"],
            "transformKql": f["transform"], "outputStream": f"Custom-{f['table']}"} for f in FEEDS],
    },
})

# Connector definition (shows the connector + status on the Data connectors page)
all_tables = [f["table"] for f in FEEDS]
resources.append({
    "type": "Microsoft.OperationalInsights/workspaces/providers/dataConnectorDefinitions",
    "apiVersion": API["def"],
    "name": "[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', variables('connectorDefinitionName'))]",
    "location": "[parameters('location')]",
    "kind": "Customizable",
    "properties": {"connectorUiConfig": {
        "id": "[variables('connectorDefinitionName')]",
        "title": "LOVI Vulnerability Intelligence (CCF)",
        "publisher": "Loginsoft",
        "descriptionMarkdown": ("Ingests LOVI vulnerability intelligence feeds (live exploitation intel, CISA KEV, "
                                "malware timeline, emerging CVEs, new CVEs, reserved CVEs and observed open-source "
                                "package vulnerabilities) into Microsoft Sentinel using the Codeless Connector Framework."),
        "graphQueries": [{"metricName": f"Records received: {t}", "legend": t,
                          "baseQuery": t} for t in all_tables],
        "sampleQueries": [
            {"description": "Exploited OSS packages, highest EPSS first",
             "query": "LoviOssObserved_CL\n| summarize arg_max(TimeGenerated, *) by CveId, Package\n"
                      "| where ExploitAvailable or KnownMalware\n| order by Epss desc"},
            {"description": "CVEs seen exploited in the wild (latest)",
             "query": "LoviLiveIntel_CL\n| summarize arg_max(TimeGenerated, *) by CveId\n| order by IpCount desc"},
        ],
        "dataTypes": [{"name": t, "lastDataReceivedQuery": f"{t}\n| summarize Time = max(TimeGenerated)\n| where isnotempty(Time)"}
                      for t in all_tables],
        "connectivityCriteria": [{"type": "HasDataConnectors"}],
        "permissions": {"resourceProvider": [{
            "provider": "Microsoft.OperationalInsights/workspaces",
            "permissionsDisplayText": "Read and Write permissions are required.",
            "providerDisplayName": "Workspace", "scope": "Workspace",
            "requiredPermissions": {"write": True, "read": True, "delete": True}}]},
        "instructionSteps": [{
            "title": "Deployed by ARM template",
            "description": ("The pollers for this connector are created by the LOVI ARM template. "
                            "To renew the LOVI access token (valid 30 days), redeploy the template with the new token.")}],
    }},
})

DEPENDS_POLLER = [DEF_ID, DCR_ID]

for p in POLLERS:
    f = FEED_BY_KEY[p["feed"]]
    resources.append({
        "type": "Microsoft.OperationalInsights/workspaces/providers/dataConnectors",
        "apiVersion": API["conn"],
        "name": f"[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', '{p['name']}')]",
        "kind": "RestApiPoller",
        "dependsOn": DEPENDS_POLLER,
        "properties": poller_props(f, p["path"], p["window"], p["dates"], p["params"], p["paging"], p["events"]),
    })

# OSS pollers: one per ecosystem via copy loop
oss = FEED_BY_KEY["LoviOssObserved"]
resources.append({
    "type": "Microsoft.OperationalInsights/workspaces/providers/dataConnectors",
    "apiVersion": API["conn"],
    "name": "[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', 'LoviOss-', replace(parameters('ossEcosystems')[copyIndex()], '.', '-'))]",
    "kind": "RestApiPoller",
    "copy": {"name": "ossPollers", "count": "[length(parameters('ossEcosystems'))]"},
    "dependsOn": DEPENDS_POLLER,
    "properties": poller_props(oss, "/oss_observed/", 1440, False, None, PAGED, ["$.results"],
                               query_param_expr={"ecosystem": "[parameters('ossEcosystems')[copyIndex()]]"}),
})

# No-data analytic rule
expected = ", ".join(f'"{t}"' for t in all_tables)
rule_query = (
    f"let expected = datatable(TableName:string)[{expected}];\n"
    f"let seen = union isfuzzy=true withsource=TableName {', '.join(all_tables)}\n"
    "| where TimeGenerated > ago(26h)\n| distinct TableName;\n"
    "expected\n| join kind=leftanti seen on TableName"
)
resources.append({
    "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
    "apiVersion": API["rule"],
    "name": "[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/', variables('noDataRuleId'))]",
    "kind": "Scheduled",
    "dependsOn": [table_id(t) for t in all_tables],
    "properties": {
        "displayName": "LOVI connector: no data received in 26 hours",
        "description": ("One or more LOVI tables received no data in the last 26 hours. The most likely cause is an "
                        "expired LOVI access token (valid 30 days). Redeploy the LOVI template with a new token."),
        "severity": "Medium", "enabled": True, "query": rule_query,
        "queryFrequency": "PT6H", "queryPeriod": "PT26H",
        "triggerOperator": "GreaterThan", "triggerThreshold": 0,
        "suppressionDuration": "PT6H", "suppressionEnabled": False,
        "tactics": [], "techniques": [],
        "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
        "customDetails": {"MissingTable": "TableName"},
    },
})

template = {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "metadata": {"description": "LOVI vulnerability intelligence → Microsoft Sentinel (Codeless Connector Framework)."},
    "parameters": {
        "workspaceName": {"type": "string", "metadata": {
            "description": "Name of the Log Analytics workspace with Microsoft Sentinel. Deploy this template into that workspace's resource group."}},
        "location": {"type": "string", "defaultValue": "[resourceGroup().location]", "metadata": {
            "description": "Region of the workspace."}},
        "loviApiToken": {"type": "securestring", "metadata": {
            "description": "LOVI access token (the 'access' value from /login/). Valid 30 days."}},
        "ossEcosystems": {"type": "array",
                          "defaultValue": ["npm", "PyPI", "Maven", "Go", "RubyGems", "crates.io", "NuGet",
                                           "Packagist", "Debian", "Android"],
                          "metadata": {"description": "One OSS Observed poller is created per ecosystem."}},
        "retentionInDays": {"type": "int", "defaultValue": 90, "minValue": 4, "maxValue": 730},
    },
    "variables": {
        "dceName": "lovi-ccf-dce",
        "dcrName": "lovi-ccf-dcr",
        "connectorDefinitionName": "LoviCCFDefinition",
        "noDataRuleId": "[guid(resourceGroup().id, parameters('workspaceName'), 'lovi-no-data-rule')]",
    },
    "resources": resources,
    "outputs": {
        "dataCollectionRuleImmutableId": {"type": "string", "value": f"[reference({DCR_ID[1:-1]}, '{API['dcr']}').immutableId]"},
    },
}

with open(OUT, "w") as fh:
    json.dump(template, fh, indent=2, ensure_ascii=False)
print("resources:", len(resources))
