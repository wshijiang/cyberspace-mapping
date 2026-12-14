# Scanner task generation policies

Administrators can manage reusable policies from runtime settings or bind one from scanner details. Policies select CIDRs, ASNs and locations within the platform-authorized ranges. Multiple ASNs form a union; ASN and location conditions intersect, and exclusions take priority. At least CIDRs or included ASNs are required. Unknown ownership never removes a filter.

## Configuration and operation

Choose sequential coverage or smart refresh, then port discovery, service inventory, vulnerability scanning, or UDP service inventory. DNS-only domain tasks are outside the CIDR policy interface. New policies default to a maximum database age of **240 days**. Existing explicit settings remain unchanged. Missing or stale required MMDB data blocks generation.

Daily task and address budgets default to **0**, meaning unlimited, and use the configured system timezone. Queue watermarks and task size limits still apply; each task contains at most 65,536 addresses. Policies intersect platform authorization and exclusions on preview and execution.

Saving creates an immutable revision. Applying it to bindings updates those scanners and cancels pending work from the previous revision; running work keeps its original parameters. A scanner can use the global pool, a custom policy, or disable automatic work. Custom bindings accept global work only when explicitly enabled. Routing candidates and existing preferences both honor this eligibility, without delaying other eligible scanners until a stale preference expires. Manual tasks retain their normal authorization and capability checks.

Preview totals cover the complete matching result; the list contains at most **10 sample task targets**. Previewing creates no tasks and reserves no budget. CPU admission, shared bounded catalogues and snapshot-scoped ASN indexes reduce repeat work; queued readers can return a published matching catalogue before the builder's cooldown ends. Cancellation does not release a running job's permit early.

## Upgrade and diagnostics

The server runs `source/database/migrate_task_generation.sql` transactionally at startup. It adds policy revisions, scanner bindings, catalogue/history tables and task metadata. Existing installations keep their previous behavior until bindings are configured. No scanner protocol upgrade is required for the policy interface; individual scan profiles still require the scanner's advertised capabilities.

Platform settings include `scanner_daily_task_limit=0`, `scanner_daily_address_limit=0` and `scanner_max_pending_tasks=1000`. Logs report index construction, compile admission, blocking-pool wait and handler latency. See the [complete Chinese reference](https://docs.abdc.world/s/task-generation/) for API fields, validation limits and local verification commands.
