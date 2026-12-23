# new-api Zpika Degradation Monitor

An independent degradation-monitoring service for new-api deployments. It schedules Pelican and optional Candy checks through the Manxue API, keeps recent results, exposes a compact public view, and provides an authenticated administrator console.

## Features

- Standard five-field cron schedules in the Asia/Shanghai time zone
- Detection schedules can combine rules separated by semicolons; defaults run every two hours on weekdays and every four hours on weekends, from 08:00 to 20:00 Beijing time
- Per-target model selection with discovery through the configured upstream API key
- Up to three attempts for failed checks
- Encrypted storage for upstream URLs, API keys, and Bark endpoints
- Public result cards and a 60-entry combined status history
- Administrator-only failure details and Bark test notifications
- Explicit CSP allowlist for embedding the public page and result artifacts
- Optional account quarantine through sub2api, with a single group recheck and team account counts in the final Bark alert

## Container image

GitHub Actions builds `linux/amd64` and `linux/arm64` images on every push to `main`:

```text
ghcr.io/spacex-3/new-api-zpika-degradation-monitor:latest
```

The Docker build runs the Go test suite before producing the runtime image.

## Configuration

Copy `compose.example.yml` to `compose.yml`, then set deployment-specific values in a local `.env`. Never commit `.env`, `data/`, `secrets/`, backups, API keys, Bark device keys, or generated result artifacts.

| Variable | Purpose | Default |
| --- | --- | --- |
| `ALLOWED_HOST` | Accepted HTTP host name | `localhost` |
| `PUBLIC_ORIGIN` | Exact administrator origin used for CSRF checks | `http://localhost:8080` |
| `MANXUE_BASE_URL` | Detection API origin | `https://manxue.ai` |
| `TRUST_CLOUDFLARE` | Trust Cloudflare client-IP headers | `false` |
| `EMBED_PARENT_ORIGINS` | Comma-separated HTTPS origins allowed to embed `/embed` | empty |

The service reads secrets from files mounted by Compose:

- `encryption-key`: a base64-encoded 32-byte key used for AES-GCM encryption
- `session-key`: a base64-encoded value containing at least 32 bytes
- `admin-token-hash`: the hexadecimal SHA-256 digest of the administrator token
- `bootstrap-base-url`: an optional initial new-api-compatible Base URL

Create these files locally with restrictive permissions. Keep the original encryption key with the data directory; changing it makes stored credentials unreadable.

## Automatic account quarantine

The administrator console can store separate HTTPS root URLs and administrator credentials for new-api and sub2api. All connection details are AES-GCM encrypted at rest and never returned to the browser. Saving this configuration requires the monitor administrator token again, in addition to the session and CSRF checks. Empty connection fields retain saved values. The feature is disabled until explicitly enabled.

Only degraded, suspicious or incorrect results for `codex-满血不降智` and `codex-不降智` are eligible. Give each target a dedicated new-api key and configure its exact token name (defaults: `鹈鹕-满血` and `鹈鹕-不降智`). The monitor requires a unique successful new-api log matching group, token name, model, completion time (within 30 seconds) and input/output tokens. The actual channel must match an exact ID/name pair: `23` / `sub2api_pro` uses the OpenAI `team` source group; `143` / `sub2api_pro_0 刀` uses `0刀team`. Other channels or mismatched names are never migrated.

Next, it requires one matching sub2api usage record in the channel’s OpenAI source group, using model, completion time and tokens including cached input. Both the selected source (`team` or `0刀team`) and destination `降智` groups must resolve uniquely. Incomplete, overlapping or excessive log pagination stops the operation. Missing or ambiguous matches never trigger account writes.

The account must still belong to the selected source group and must not already belong to 降智. Only the selected source membership is replaced by 降智: unrelated memberships are preserved. The final notification names the source group that was migrated. A persisted intent precedes the write, and a fresh read verifies the complete resulting membership set. A failed write is never retried automatically; if verification is uncertain, that account is blocked from further automatic migration until an administrator investigates. The audit survives restarts. Do not run multiple monitor instances against the same state directory. Sub2api's update API has no conditional-write transaction with manual administrator changes, so avoid editing the same account's memberships during automatic handling.

After a confirmed migration, the target runs one recheck (with the existing maximum three request attempts), without changing its cron schedule or recursively quarantining more accounts. The original alert is followed by one final processing alert, including skipped/failed outcomes. A normal recheck means that the **group** passed; routing may have selected another channel. Completed history is bounded to 100 events; unresolved migrations are retained for manual review. Only administrators can read these audit events.

For eligible targets with automatic handling enabled, the first degradation Bark waits for account correlation and names the account (name and ID), source group and actual channel before the immediate recheck. The final Bark repeats those details and includes the migration/recheck outcome. If correlation fails, both messages explicitly report that the account could not be uniquely identified and give the safe reason. Unnamed accounts still show their ID; account names are sanitized and stay out of public results.

Final Bark messages include current team counts: available, rate limited and total. Error, disabled, expired, overloaded or temporarily unschedulable accounts are counted as other unavailable when applicable. A statistics API failure is reported explicitly instead of showing zero. “Test management connection and team statistics” uses saved settings and only reads management data; it does not migrate accounts or start paid detections.

Security references used for this integration: OWASP ASVS **5.0.0** (3.5.1 CSRF, 11.3.3 authenticated encryption, 12.3.1–12.3.2 encrypted service connections and certificate validation, 16.2.5 credential-free audit data), Authentication Cheat Sheet and Session Management Cheat Sheet. External credentials stay server-side; redirects are rejected. This is a focused control review, not a full application ASVS certification.

## Scheduled sub2api status reports

The administrator console provides a separate report switch, five-field cron expression, low-account thresholds, next scheduled time and last delivery result. The default cron is `0 8-22/2 * * *` in Asia/Shanghai: daily at 08:00, 10:00, 12:00, 14:00, 16:00, 18:00, 20:00 and 22:00. Enable reporting after saving the existing sub2api credentials and Bark endpoint. Automatic quarantine can remain disabled independently.

Each report reads the OpenAI groups named exactly `team`, `降智`, `free` and `0刀team`, and sends one Bark with available, rate-limited and total account counts. Other unavailable accounts are shown separately. By default, team available **below 5** or 降智 available **below 1** produces a prominent title and a warning before the counts. Thresholds are editable; 0 disables that group's low-account warning. Free and 0刀team have no low-account threshold. Missing/ambiguous groups or failed reads are reported as unknown, never zero, while other groups are still included. Transient login/group-list connection errors and HTTP 429/502/503/504 are attempted at most three times within the existing report deadline; invalid credentials are not retried. Failures include the stage and a safe local error message, without upstream addresses, credentials or response bodies.

“Send status notification now” uses the saved thresholds and does not change the recurring schedule, migrate accounts, or run paid checks. Scheduled slots are persisted before delivery to prevent duplicates after restarts. Missed slots older than one minute are skipped, so restarting at night does not replay daytime reports. An uncertain Bark response is not automatically retried; inspect the last delivery result and use the manual button if needed. Reports use the existing Bark endpoint independently of the detection result notification scope.

## Development

```bash
go test ./...
docker build -t degradation-monitor:dev .
```

Production hosts should pull the image built by GitHub Actions. They do not need the Go toolchain or a local image build.

## Public display and internal detection cadence

On first startup of the account-probe version, all existing public targets receive `0 8-20/2 * * 1-5; 0 8-20/4 * * 0,6` (Asia/Shanghai): weekdays every two hours and weekends every four hours, 08:00–20:00. A separate marker makes this a one-time configuration change, not an override on every restart. The former ten-minute Pelican sampler is removed. Preserve the pre-upgrade Compose, data, encryption keys and schedule backup before deploying.

The two protected targets `codex-满血不降智` and `codex-不降智` continue to keep manual runs and remediation rechecks internal. Previously published results retain their original publication classification, including historical weekend two-hour checks; changing future cadence must never remove retained public history.

Publication intent is encoded in new result ID prefixes (`public_` / `internal_`), selected before retries and preserved across restarts. Legacy results use their actual start time and known recheck IDs; old timeline entries whose detailed record was already pruned estimate the start from completion time and duration. No JSON schema/version changes are needed. Each target keeps up to its configured retention count of public results plus the same number of internal results, so frequent checks cannot evict its public cards or artifacts. The public timeline keeps 60 published entries across all groups. Old images can read the same state; rolling back restores their previous display/retention behavior.


## Private per-account Candy checks

This feature requires the custom Sub2API `POST /api/v1/admin/accounts/{id}/quality-probe` endpoint. It is disabled by default. Upgrade and verify the **production** Sub2API instance first; do not point a recurring plan at an isolated clone sharing production OAuth credentials. The monitor itself is still built on GitHub, not on the production server.

The administrator console configures source group IDs, a quarantine group, cron, model, reasoning, concurrency (1–20), retention (1–30 days), and automatic movement/restoration independently. Defaults are `gpt-6.1-sol`, `high`, `0 8-20 * * 1-5`, ten accounts per batch, seven days, and only the exact `business` plan type. Custom comma-separated plan types or all plans are available. Plan-limited checks skip unknown plans; selecting all plans includes unknown ones. Only ordinary, schedulable OpenAI OAuth accounts supported by the endpoint are probed. All other selected accounts receive an explicit skip/unknown result.

Sub2API connection settings reuse the encrypted management connection, with an optional administrator Key (`x-api-key`) taking precedence over login credentials. A normal user API Key does not work. Saving connection or automatic-action settings requires the monitor administrator token, session and CSRF protection. Scoped keys must cover account/group reads, quality probes, membership updates and, for existing Pelican correlation, usage reads. Management URLs remain HTTPS-only. Connection tests read groups and authenticate; they do not send model requests or prove the quality endpoint works. Use the single-account check after production upgrades, then a small selected group before enabling hourly automation.

### Question, completeness and retries

The fixed candy question and accepted answer specification follow ranxi2001/sub2api production `06958da715c205487703037cc40f4209892236b4` (the builtin candy path), also used by the custom Sub2API integration contract. The answer is 21. Grading runs locally; it does not contact Manxue or a judge model. Only a certified complete, nonempty SSE answer is graded; a partial answer containing 21, EOF or HTTP 200 alone is not a pass. Null usage remains unknown. The SSE client has a 150-second total deadline, 256-KiB answer and 2-MiB input limits, checks account/model identity and rejects redirects.

An initial wrong answer uses the remaining shared request budget for confirmation. At least one complete wrong answer and no complete correct answer confirms degradation, even if other attempts returned errors. Any complete correct answer vetoes quarantine for the round; a mixture of correct and wrong answers remains mixed. With the optional stream-error isolation policy disabled, three errors without any complete answer remain unknown and do not trigger quarantine. The watchdog and explicit-overload policies below are independent of wrong-answer grading. Empty-output HTTP/upstream 429/500/502/503/504 and certified stream-terminal `error`/`failed` results may retry after five and ten seconds. A single account has a shared three-request budget, including wrong-answer confirmation and restoration checks. Request errors never count as wrong answers; they also do not erase an independently completed wrong answer. Authentication/permission failures, busy states and identity mismatches stop the account check without moving it, even after an earlier wrong answer. Partial output alone is not retried. Restoration requires the configured number of consecutive correct answers within this budget, no wrong answer, and no failed request anywhere in that round. A failed attempt followed by correct answers is insufficient for restoration. API permission/version failures or concurrency-service errors stop later batches; a batch with at least three unknowns comprising at least half its accounts also stops. Busy accounts are skipped. Runs never overlap, last at most 55 minutes and do not replay missed cron slots or unfinished requests after restart.

### Recovery-program exclusion and original groups

Configure the existing 401 recovery program's HTTPS URL, dashboard username and password. The monitor authenticates and reads `/api/v1/accounts/{id}` before model requests and membership writes. Only healthy accounts receive Candy requests; recovering, terminal and unmapped accounts are skipped. Accounts with authentication/error/unknown states within the selected group and plan filters enter credential review instead of silently skipping. A failed recovery connection stops further work. These are point-in-time checks, not an atomic shared lock with the independent recovery worker. The monitor does not write credentials or schedulability.

When an account finishes with unresolved request errors, the monitor sends one authenticated `POST /api/v1/accounts/{id}/credential-check`, containing the round ID and observed group IDs. Recovery independently checks current membership, automatic-relogin policy and active tasks, then refreshes usage for that single account (`force=true`). Completed review results are deduplicated by account and round. Only an account-level OAuth authentication failure queues recovery; administrative API authentication failures, 429, network errors and ordinary 5xx do not. Passive quota data alone is inconclusive; recovery may read the latest account error to confirm authentication failure, without sending another model request. A later successful Candy answer in a source group needs no review. A quarantine account whose round included a failed request cannot restore during that round and retains credential review. Existing confirmed-wrong-answer migration rules remain unchanged.

For Candy 401 handoffs the first Bark account alert shows the current recovery results. The monitor reads recent recovery tasks and requires a unique match by account ID, trigger and credential-check time before pinning a task ID. A pending batch is checked once a minute until all tasks finish or 15 minutes after the Candy checks finish. Only these batches receive a follow-up. The encrypted pending file survives restarts. Missing or ambiguous results stay unconfirmed. Recovery keeps its own per-account notifications. A successful recovery means the credential task succeeded and does not change the original Candy grade.

Review results are stored in private round history and appended to the existing whole-round Bark account alert, including unresolved mixed results that underwent review. Pending or interrupted reviews are not replayed after restart. Recovery success does not move the account; future Candy checks decide restoration. Existing recovery logic handles confirmed disabled accounts and their configured destination groups.

Upgrade recovery first, then the monitor. Verify a single-account review before disabling `credential_check_enabled` for the groups covered by Candy. Keep their automatic-relogin policy enabled: it authorizes probe-triggered recovery, independently of the scheduled usage-check switch. Groups outside Candy's group/plan filters and nighttime gaps receive no extra coverage from this integration. Re-enable scheduled usage checks before rolling back either service if those checks are required.

The quarantine group is included by default and uses the same plan filter. Automatic movement and automatic restoration are separate, initially disabled switches. Movement removes every selected source membership currently held by the account, adds the quarantine group and preserves unrelated groups. Restoration requires a stored, verified original membership snapshot owned by this monitor and unchanged current memberships; it restores that original set. By default two consecutive complete correct answers in the same round are required, configurable to one or three. By default, legacy quarantined accounts without a trustworthy snapshot are not restored. An optional administrator policy supplies a private email list and two destination groups: listed emails restore to the listed destination, other Plus/Business (`plus`, `business`, `team`) accounts to the fallback destination. This also admits paid legacy accounts in quarantine to testing, without changing the source-group plan filter. Email matching is exact and case-insensitive, keeps plus-address suffixes, and prefers credential email over a bare email account name. The list is encrypted with the private configuration and returned only by the authenticated admin endpoint. Existing movement journals take precedence; conflicting/manual group changes or uncertain writes cannot be bypassed by this fallback. Deleted groups, manual membership changes, account changes during detection, recovery activity and unresolved writes stop automatic action.

An independent Free migration switch queries the existing Sub2API `GET /api/v1/admin/openai/accounts/{id}/quota` endpoint each round for active ordinary OAuth accounts in the configured source/quarantine groups, before paid-plan filtering. It requires a fresh explicit plan and matching ChatGPT account ID (or email if no account ID is stored), not cached credentials or model errors. A confirmed Free account skips the candy model, is rechecked before writing, and moves from configured source/quarantine memberships to the Free group while preserving unrelated memberships. Known rate-limited recovery status is allowed for this non-model path; recovering, unknown and authentication-error states are not. Scoped admin keys need `openai.quota.read` and `accounts.identity.read` as well as group read/update permissions. The monitor never invokes quota reset or credential refresh endpoints; the existing Sub2API quota endpoint retains its own behavior (unrestricted administrator queries can signal its already-configured auto-reset worker). Query/identity failures cause an unknown result and no membership write. These new policies default disabled, and older clients omitting the policy preserve it.

Both public Pelican handling and private Candy handling share the same movement journal and serialization. New Pelican movements also save the original group snapshot. Intent is persisted before PUT, then GET verifies the complete group set. Uncertain writes are never automatically retried or undone; review them manually. A batch of successful account movements/restorations triggers at most one private Pelican recheck per enabled protected public group, unless that group already has a detection running. This verifies group routing, not recovery of the original account.

### Private history and notifications

Encrypted configuration, per-round summaries, per-account answers and movement provenance live in `data/account-probes/`, separate from public history and HTML retention. Public endpoints never return this data. Administrator details are paginated at 50 accounts and include answers, completion, usage, failure categories and per-account Bark delivery status. In-flight accounts show running/retesting; the final round finish time includes group rechecks and notification delivery, with a separate checks-finished timestamp. Group names load on opening the administrator settings. Completed history expires according to retention; unresolved movement evidence and the current per-account provenance are retained. Restart marks unfinished rounds interrupted and never replays pending writes. Auto-refresh stops after ten minutes; the refresh button restarts it.

Bark continues to use the `降智检测` group. Round account alerts identify the account name/ID and concise result/action; model, plan and answer evidence remain in administrator history; summaries report pass, confirmed degradation, isolation errors, mixed, unknown and skipped separately, plus source/quarantine account counts and private rechecks. Normal rounds notify only when their separate checkbox is enabled. A Bark failure is recorded and does not replay probes or movements. Existing scheduled Sub2API inventory reports remain separate and unchanged.

### Deployment and rollback

Back up Compose, all data and encryption keys, tag the current running image with a persistent local rollback tag, and retain its image line as a Compose comment. Pull the fixed GitHub image, then use `docker compose up -d --no-build` for the monitor service only. Check health, public cards/artifacts, admin access and the new single-account path before enabling automation. Preserve current plus two previous rollback images. No new-api image change is needed.

To roll back, stop the internal round, preserve its journal, select the commented previous image and run `docker compose up -d --no-build` again. Older images ignore the separate private probe directory. Restore the prior schedule deliberately if desired; do not overwrite newly created public results with an old full-state backup. Image rollback does not move accounts back automatically. The old state schema remains version 1.

### Round account alerts and movement CSV

Internal Candy account alerts are sent once at the end of each round (also on early failure or cancellation), with no ten-account split. Only verified migrations/restorations/Free moves, uncertain membership writes requiring review, and request failures are listed. Accounts already in quarantine that remain degraded, unchanged mixed results without credential review and ordinary successful/skipped accounts stay in administrator history without repeated account alerts. Each selected account is listed once with a group prefix, name/ID and a short result/action. Failures show the membership recorded at detection time; verified moves show original → destination groups from the matching round movement journal. Multiple memberships are retained; missing group names fall back to IDs, and unconfirmed/stale movements never claim a verified destination. Delivery status is saved per account before/after sending; uncertain or failed deliveries are not automatically replayed. A separate concise final round summary retains the existing notification rules and recheck results. Its group counts exclude Free, put `0刀team`, `team`, then quarantine in the requested order (additional source groups sort by descending account count), and omit quarantine when its testing is disabled. Existing independent scheduled inventory reports retain their configured groups.

All Bark messages use JSON POST to the configured device URL, preserving literal plus signs in account names and avoiding URL length limits. Bodies retain secret redaction without the old 500-character error-detail truncation. There is no application-level account-count limit; Bark/APNs payload size limits still apply and delivery rejection is recorded as failed.

The administrator-only **Download group changes CSV** link exports `/api/admin/account-probes/changes.csv`, with Beijing time, account ID/name, original/destination group names and IDs, reason, confirmation status and evidence ID. A UTF-8 BOM supports spreadsheet programs, cells are CSV-escaped and formula-leading text is neutralized. The response is not cacheable and requires the existing administrator session. It does not execute any migrations.

Each new Candy migration/restoration/Free move and Pelican migration has a separate encrypted event under `account-probes/changes/`. An intent is persisted before a membership write, and confirmation follows the read-back. Pending/uncertain operations are explicitly labeled, never presented as successful. Events are retained independently of the seven-day detection history and are included in the data-volume backup. Pre-upgrade records provide only the latest owned movement snapshot; it is exported as historical data without inventing earlier overwritten transitions. Records only cover operations performed by this service, not arbitrary changes made directly in Sub2API. Existing schema and original-group recovery snapshots remain compatible; image rollback does not undo external membership changes.

### Read-only recovery provenance

`GET /api/admin/account-probes/origins/{id}` uses the existing administrator session and returns only account ID, recorded plan, current/original group IDs and provenance status. It never starts model tests, performs recovery, or changes memberships. Recovery can use a confirmed movement to map the original group to its configured disabled-account destination; accounts without a movement may use the already configured administrator email policy. Manual membership conflicts, unresolved writes and corrupted records return `blocked` instead of falling back to a guessed origin. Missing evidence returns `unknown`. The response omits email lists, upstream addresses and credentials, and uses `Cache-Control: no-store`.

### Overload isolation and low-availability watchdog

Enabling overload polling also checks OpenAI request errors across groups for Sub2API's explicit `cyber_policy` classification. The request-error query includes excluded events and HTTP 200 streaming blocks. This alert uses the existing administrator Bark destination and does not run model tests or change group membership. A unique match includes the NewAPI username (including email-style usernames), customer ID, channel, log ID and matching method. The public page receives none of these fields.

The monitor allows five seconds for logs to settle and looks up NewAPI usage and error logs within two seconds of each block. A unique upstream request ID match takes priority. When the upstream ID is missing, only a unique channel, model and streaming-mode match on the known team routes is reported as a time-based estimate. Unmatched or ambiguous events still trigger an alert without customer details. The encrypted delivery journal stores Sub2API log IDs and timestamps. Failed Bark deliveries retry while the event remains in the rolling window.

The internal probe settings include an optional, independent 24-hour watchdog. Its error isolation and inventory alerts default disabled; existing installations do not start background migrations just by upgrading. It reuses the selected Candy source groups, quarantine destination, administrator connection, recovery exclusion, Bark `降智检测` group, verified original membership journal and movement CSV. Source-account plan/type filters still apply to error-driven isolation. Inventory counts include all OpenAI accounts in the named groups, regardless of the Candy plan filter.

Defaults: poll every 5 minutes; count unique requests per account within the most recent 30 minutes; test the account when the count **exceeds 3** (the fourth occurrence). The administrator form displays the inclusive trigger count: enter 1 to retest on the first occurrence (stored as `exceeds: 0` for backwards compatibility). Successful requests do not clear the window. Each poll reads server-filtered `ops/upstream-errors` pages with explicit source group and time boundaries. Only messages containing `overload`, `overloaded` or `server_is_overloaded` count; ordinary HTTP 503 does not. The same account/request ID counts once, falling back to log ID only when request ID is unavailable. Events at or before the account's latest verified restoration are excluded, preventing old evidence from immediately quarantining it again.

Reads are bounded to 10 pages of at most 500 rows across source groups, with a 40-second log-fetch deadline, a 10-second management-request timeout and a three-minute total cycle limit. Cycles do not overlap. Changed/incomplete pagination, permission errors and page-budget exhaustion produce an administrator-visible error instead of silently claiming a complete scan. The window is re-read each cycle, so missed cycles do not create an unbounded history catch-up. Expected latency is up to one poll interval plus query/processing time. Each new log is expanded through its detail endpoint, including retries even when the final error differs. Up to 200 new details are read per cycle. The rolling cache keeps only normalized hits in memory.

On reaching the threshold, the watchdog sends one ordinary account connection test with `hi` (up to five concurrent accounts, 25-second timeout). It switches from `gpt-6.1-sol` to `gpt-6.2-sol`, otherwise testing `gpt-6.1-sol`. This can consume upstream quota. An encrypted per-account reservation prevents repeat tests for 30 minutes across restarts. A new log is required afterwards. Only explicit overload on the alternate model triggers isolation. An account-level 401 goes to the existing recovery credential check. Success, 429, ambiguous errors, administrative HTTP failures and timeouts leave memberships unchanged.

Ops monitoring must be enabled. When the configured administrator email/password is available, the watchdog uses that login for Ops access; otherwise the configured administrator key must have the necessary Ops, account-read and membership-update permissions. No additional credentials are exposed in the browser.

Isolation removes configured source memberships and adds quarantine while preserving unrelated memberships. Recovery-in-progress, terminal/unknown recovery state, concurrent account changes and uncertain writes still prevent migration. Accounts with active rate limits are skipped. The service does not change credentials or scheduling flags. The migration reason states **overload isolation**, not a proven cognitive failure. Default minimum isolation time is 30 minutes, configurable down to zero. Candy skips an owned isolation while this cooldown is active. Afterwards it can restore only after a clean round of the configured consecutive correct answers and current account/recovery checks. Automatic restoration must remain enabled; a correct answer alone never bypasses the cooldown or missing original-group evidence. Watchdog isolation does not launch an extra paid Pelican recheck.

Candy can immediately isolate a certified upstream 529 or explicit overload category, subject to its automatic-migration switch. **The deployed Sub2API quality-probe contract hides specific stream error codes**: a stream `server_is_overloaded` currently reaches the monitor only as generic `error`/`failed`. The optional “isolate generic stream errors” checkbox defaults off and explicitly records that the actual code is unknown. With it enabled, a certified HTTP/upstream-200 stream failure first undergoes the existing credential check: confirmed OAuth failures go to recovery; only a healthy/non-authentication result permits isolation. A management 503, network timeout, concurrency-service failure, ordinary upstream 503 or explicit 401 does not become overload through this policy. No Sub2API modification is included.

Low-availability alerts have separate configurable thresholds for `team` and `0刀team` (default 15 each; zero disables one group). Accounts in error, cooling, expired, unschedulable or rate-limited states are not counted as available. A successful reading below the threshold sends an alert with available and total counts; persistent shortages repeat at the configurable reminder interval (default 60 minutes), and recovery sends one notification. Read failures are reported as unknown, never zero. Same-cycle moves and shortages are combined into one Bark message. Monitor errors use the same reminder interval; the administrator page shows the latest error, notification delivery state and last successful check. Existing cron inventory reports stay separate.

The new configuration fields and `watchdog-state.enc` are optional and encrypted. No Sub2API database/schema change is needed. Previous monitor images can read existing data while ignoring the new fields, but do **not** enforce the new cooldown/error-free-restoration rules or run the watchdog. Before rolling back, disable automatic restoration if those isolation rules must remain in force; preserve current movement/audit files. Rolling back an image does not revert group changes.
