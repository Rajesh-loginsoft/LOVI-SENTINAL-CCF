# LOVI → Microsoft Sentinel: handoff (2026-12-09)

## Status: working end to end
- **Connector (level 2):** Sentinel → Data connectors → *LOVI Vulnerability Intelligence (CCF)* → paste LOVI token → **Connect**. Creates 16 pollers (6 feeds + 10 OSS ecosystems). Data arrives in ~15 min.
- **Token renewal:** Logic App `lovi-token-renewal` runs weekly, logs in to LOVI with secrets from Key Vault `lovi-kv-faqk6lnwfr42q`, and updates the token on every poller in place. First run succeeded.
- **Backstop:** analytic rule "LOVI connector: no data received in 26 hours".
- **Cost:** ~8.6 MB/day, about $1–1.50/month; Logic App pennies. Disconnect = no ingestion cost.

## Azure resources (RG `lovi_feed`, eastus, workspace `LOVI-LAW`)
- DCE `lovi-ccf-dce`, DCR `lovi-ccf-dcr` (7 streams, KQL transforms)
- 7 tables: LoviLiveIntel_CL, LoviCisaKev_CL, LoviMalwareTimeline_CL, LoviEmerging_CL, LoviCves_CL, LoviAdvisoryReserved_CL, LoviOssObserved_CL
- Connector definition `LoviCCFDefinition` + Content hub package "LOVI Vulnerability Intelligence" 3.0.0
- Key Vault `lovi-kv-faqk6lnwfr42q` (secrets `lovi-username`, `lovi-password`, `lovi-org-id`), Logic App `lovi-token-renewal`
- Possibly still to delete (if not done): DCR `Microsoft-Sentinel-lovi-ccf-dcr-824a0896-b48`, DCE `ASI-824a0896-…`, `lovi-echo-dcr`, table `LoviEcho_CL`

## Files
| File | Purpose |
|---|---|
| `mainTemplate_all.json` | **All in one**: connector (l2) + Key Vault/token renewal + enrichment playbook + optional automation rule, as nested deployments. Generate: `python3 -I build_template_all.py mainTemplate_all.json`. |
| `mainTemplate_l2.json` | **The current connector template** (level 2, Connect button). Deploy with "Deploy a custom template". |
| `build_template_l2.py` | Generates it: `python3 -I build_template_l2.py mainTemplate_l2.json` (reuses `build_template.py`). |
| `tokenRenewal.json` | Key Vault + Logic App template for weekly token renewal. |
| `mainTemplate.json` / `build_template.py` | Level 1 (pollers deployed directly, token as a parameter). Fallback / source of feeds. |
| `verify-lovi-counts.md` | Steps to compare LOVI API counts with Sentinel counts (not yet run). |
| `echoTest.json`, `baggageOverrideTest.json` | Old diagnostics, not needed. |

## Lessons found by testing (not in Microsoft docs)
1. **Don't put a DCR inside the package.** The portal then deploys its own DCR + `ASI-` DCE at Connect, which got no data. Pollers use `lovi-ccf-dce`/`lovi-ccf-dcr` via `reference()` at deploy time.
2. **Never re-create pollers under a previously used name** — they send no data. Each Connect now adds a random 8-char suffix (`newGuid()`), e.g. `LoviCvesPoller-3f9a1c2e`.
3. **After redeploying the template**, hard-reload the portal (Cmd+Shift+R) and reopen the connector page before Disconnect/Connect, or the portal uses a cached template. Check with deployment `DataConnector-LoviCCFDefinitionConnections`.
4. Keep the header `baggage: source=sentinel` on all pollers (and the login call).
5. Key Vault secrets typed in the portal failed login; setting them with `az keyvault secret set` from `read` prompts worked.
6. Data is appended on every poll: query with `summarize arg_max(TimeGenerated, *) by CveId` (OSS: `by CveId, Ecosystem`).

## Redeploy from scratch
1. Deploy `mainTemplate_l2.json` (RG `lovi_feed`, workspace `LOVI-LAW`).
2. Hard-reload portal, open the connector page, paste token, Connect.
3. Deploy `tokenRenewal.json` (needs Owner/User Access Administrator; Admin Object Id = `az ad signed-in-user show --query id -o tsv`), add the 3 secrets, Run the Logic App once.

## For Content hub customers (recommendation)
Best: CCF `JwtToken` auth so the connector logs in by itself — needs LOVI `/login/` to accept `org_id` as a header or query parameter (CCF can't add extra body fields). Alternative: non-expiring per-customer API keys. Logic App renewal = POC/interim.

## Next
- **Enrichment research** (for Naren): KQL joins with Defender TVM (`DeviceTvmSoftwareVulnerabilities`), analytic rules on Lovi tables, incident-enrichment playbook, watchlists / TI indicators — verify against Microsoft Learn.
- Run `verify-lovi-counts.md`.
- Later: dedup, workbooks/queries in the package, choose OSS ecosystems at Connect.

Rules: never ask for, repeat or store LOVI credentials/tokens; no loginsoft.com email addresses in outbound requests.
