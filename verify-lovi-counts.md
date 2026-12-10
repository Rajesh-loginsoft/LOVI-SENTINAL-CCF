# Verify LOVI data in Sentinel (to do later)

Goal: compare the totals LOVI's API reports with the unique records in Sentinel (workspace LOVI-LAW, RG lovi_feed).

## State when this note was written (2026-12-09)
- Level 2 connector works (mainTemplate_l2.json, built by build_template_l2.py): paste token on the connector page, Connect.
- The connector is **disconnected** right now (no pollers, no new data, no cost).
- Open question: every Connect recreates pollers with the same `-v2` names. On 2026-12-09, pollers recreated under
  previously deleted names sent no data. If a Connect gives no data within ~15 min, change the generator to give
  pollers a new random suffix per Connect (`newGuid()`, as Microsoft's SentinelOne connector does).
- To run the check below, Connect first and wait ~15 min for the load.

## 1. Counts from LOVI (Azure Cloud Shell, Bash)
Prompts for the token without showing it. Keep the token in Cloud Shell; never paste it into chat.

```bash
read -s -p "LOVI token: " T; echo
```

```bash
B=https://api.loginsoft.com/vi/client/v1; D1=$(date -u -d yesterday +%F); D2=$(date -u +%F); H=(-H "Authorization: Bearer $T" -H "baggage: source=sentinel")
for p in "cisa/?page_size=1" "emerging/" "advisory_reserved/" "live_intel_cti/?start_date=$D1&end_date=$D2" "cves/general/?start_date=$D1&end_date=$D2"; do echo "$p -> $(curl -s "${H[@]}" "$B/$p" | jq '.count')"; done
for e in npm PyPI Maven Go RubyGems crates.io NuGet Packagist Debian Android; do echo "oss $e -> $(curl -s "${H[@]}" "$B/oss_observed/?ecosystem=$e" | jq '.count')"; done
```

```bash
unset T
```

`null` on a line = that feed returns no total.

## 2. Counts in Sentinel (Sentinel -> Logs, KQL mode)

```kusto
union withsource=Table LoviCisaKev_CL, LoviEmerging_CL, LoviAdvisoryReserved_CL, LoviLiveIntel_CL, LoviCves_CL, LoviMalwareTimeline_CL
| where TimeGenerated > ago(1d)
| summarize Rows = count(), UniqueCves = count_distinct(CveId), Last = max(TimeGenerated) by Table
```

```kusto
LoviOssObserved_CL
| where TimeGenerated > ago(1d)
| summarize Rows = count(), Unique = count_distinct(strcat(CveId, "|", AlternateId, "|", Package)) by Ecosystem
```

## How to compare
- CISA KEV, Emerging, Advisory Reserved, the 10 OSS ecosystems: LOVI count should equal the Sentinel unique count.
- Live Intel, CVEs: fetched by date window, so small differences are normal (poller window != calendar days).
- Malware Timeline: one summary record, 1 row is correct.
- Duplicate rows are expected (each poll appends); always compare unique counts.

Reference: first load on 2026-12-08 = OSS 5,546, CISA KEV 1,815, Advisory Reserved 1,377, CVEs 976,
Live Intel 52, Emerging 30, Malware Timeline 1.
