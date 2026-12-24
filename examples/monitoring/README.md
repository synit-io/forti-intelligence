# Monitor inventory with Prometheus

Use an existing local Prometheus installation and the server's HTTP transport. These rules read numeric gauges without calling MCP tools or a model. They do not test end-to-end traffic.

1. Copy [rules.yml](rules.yml) beside your Prometheus configuration. Merge the entries below into the existing lists. The target assumes both processes share the loopback interface and the default server port. Use the deployment's existing bearer authentication when enabled.
2. Keep the job name or change it in every rule. Adjust the 7200-second age threshold to your refresh schedule. It allows two default one-hour intervals.
3. Check the configuration with `promtool check config prometheus.yml` and reload Prometheus. Inspect the target and Alerts page.

```yaml
rule_files:
  - rules.yml
scrape_configs:
  - job_name: forti-intelligence
    scrape_interval: 1m
    static_configs:
      - targets: ["127.0.0.1:8080"]
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: 'forti_intelligence_(inventory_ready|inventory_age_seconds|refresh_errors|stale_profiles|unavailable_devices)'
        action: keep
```

Prometheus fetches the whole `/metrics` response locally and retains only the five selected server gauges plus its own scrape metrics. Other series can contain profile labels. Avoid forwarding the raw response or target identifiers to a model.

| Alert after five minutes | What to check |
| --- | --- |
| FortiInventoryMissing | The job is absent, a scrape failed or a gauge is missing. Check the target, authentication and first inventory refresh. |
| FortiInventoryStale | Inventory is unready, old, has refresh errors or contains stale profiles. A ready server can still serve retained data. Inspect [inventory freshness](../../docs/operations.md#inventory-freshness-and-scope). |
| FortiDeviceUnavailable | The latest successful device list reported an offline device. Inspect `unavailable_devices[].stale` and `status_as_of` in `inventory_status`. The count includes earlier notices retained through failed or skipped discovery. Check the current device list before declaring recovery. |

The refresh error gauge describes the latest refresh. A sustained alert can reflect one failed refresh. Run `promtool test rules test.yml` from this directory to check healthy, overdue, failed, offline and missing data.
