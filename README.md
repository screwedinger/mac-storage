# mac-storage-audit

A read-only, offline macOS disk-usage scanner. V1 is retained unchanged in Git history as a performance baseline; the active scanner is always `audit.py`. V2 adds structured reporting and live diagnostics. V3, **Storage Atlas**, adds a standalone interactive viewer. V4 adds an experimental C-backed metadata reader and an interleaved benchmark; Python remains the default. V5 adds single-pass file insights, battery diagnostics, permanent local report history and automatic report discovery. No third-party Python packages or cloud services are required. The scanner never modifies or deletes scanned files. The optional V6.1 dashboard Trash action is separately enabled and explicitly confirmed.

## Run on macOS

Clone once into an existing development directory:

```bash
git -C ~/Developer clone https://github.com/screwedinger/mac-storage.git
```

For the widest coverage, give Terminal Full Disk Access in System Settings, then reopen Terminal. On subsequent runs, pull the latest source as your normal user and execute the stable entry point:

```bash
git -C ~/Developer/mac-storage pull --ff-only
sudo /usr/bin/python3 ~/Developer/mac-storage/audit.py --json "$HOME/Desktop/storage-$(date +%Y%m%d-%H%M%S).json"
```

Review new source before running with administrator privileges. Use `sudo` only for the scan, not Git, to avoid granting the Git operation root privileges or creating root-owned repository files. The scanner refuses to overwrite an existing JSON report. Progress is printed to stderr; `--json -` outputs JSON only to stdout. If `/usr/bin/python3` is unavailable, use the absolute path of an existing Python 3.8+ interpreter.

## V7 — double-click launcher, live view and manual history

One-time setup in your existing clone, as your normal user:

```bash
cd ~/Developer/mac-storage && git pull --ff-only && python3 install_launcher.py --allow-trash
```

Double-click **Storage Atlas Cleanup.command** on your Desktop to open the local dashboard. It runs the same Python backend in Terminal without typing anything; close that Terminal or press Ctrl+C to stop. Installation without `--allow-trash` creates **Storage Atlas.command**, with Trash disabled. The installer never replaces an existing launcher; the shortcut uses your current clone and no automatic git pulls. The backend remains non-root. Keep one launcher session open.

## V8 — whole-disk live changes, duplicates and historical diagnostics

Update your existing clone using `git pull --ff-only`, stop the old launcher session (Ctrl+C), and double-click the existing launcher again. No reinstall needed.

- **Live changes:** default scope is the internal APFS Data volume, with optional home or custom folder. Free space and power update roughly every five seconds while visible. A background metadata scan establishes a baseline, then repeats after a 30-second cooldown; Refresh file scan requests another pass. Completed passes compare all observed paths, showing largest file and location changes. It uses temporary disk-backed SQLite indexes to bound RAM, excludes its own indexes and reports from file attribution, and displays their allocated scratch size. The usable-space reading still includes these files. If the page closes or is hidden, an in-progress scan checks for polling inactivity and stops after about 25 seconds, subject to individual filesystem calls finishing. No automatic saved snapshots. Protected directories, mount exclusions, hard-link attribution and files changing mid-scan can affect results; a path missing from an index is not conclusive evidence of deletion. The normal-user dashboard never gains admin privileges.
- **Duplicates:** explicit menu and dashboard shortcut. Select an indexed snapshot and click Find identical files. An asynchronous local job filters same-size regular personal files, samples content, then verifies matching candidates with full SHA-256; progress and redundant logical bytes for displayed groups are reported. Hidden and system/app data, reports, hard links and symlinks are excluded. File contents never leave the Mac. Review each match using Reveal in Finder; no automatic removal. APFS clones may mean actual freed space differs.
- **Power view:** maximum-capacity and cycle-count trends using saved measurements, including measurements from all discovered reports; no extrapolated degradation. **Applications:** selected app's historical allocated footprint and per-snapshot changes. **Compare scans:** compare two compatible full SQLite indexes, including paths not retained in JSON rankings, optionally filtered by path. Missing paths are explicitly distinguished from measured size changes.
- **Performance:** current snapshot progress (when launched by Save snapshot) is published atomically while traversal runs and can be graphed. Saved scan timelines are historical. Lightweight live load average and system power update while Performance is visible. Battery polling cannot block the disk/scan progress response. Manually generated reports are rediscovered every 15 seconds while the dashboard is visible.

Finder reveal, Open and the optional previously enabled Trash workflow are unchanged. For read-only operation use the launcher without `--allow-trash`. Ollama models should be managed by Ollama itself, not by removing shared blobs directly.


**Save snapshot** opens a Terminal window and runs the existing full sudo scan, requiring your own password entry when macOS requests it (the dashboard never sees the password). Confirm the button and any Terminal Automation permission. New JSON + SQLite files are saved to the existing private Desktop report folder, then loaded automatically upon successful job completion. Each snapshot records the available full-scope audit metadata, APFS totals, battery/power and diagnostics, plus the file index; it is not a file-content backup, and permission/mount exclusions or unavailable telemetry still apply. No timer or background daemon creates saved snapshots. An optional normal-user launchd schedule is a future feature; it cannot silently obtain admin access. If the Terminal is cancelled or killed before the exit marker, restart the dashboard to clear the pending state; existing reports remain untouched. For alternative report directories the button is unavailable; use your existing manual command.

**History** provides weekly/monthly summaries over the lightweight measurements from all saved reports on disk (full details still obey the viewer memory cap). It compares the end of each recorded period with the previous recorded period end, displaying actual observed dates, cycle-count difference, 30-day equivalent cycle rate, free-space and allocation changes, and last observed health. The first period compares its own earliest/latest samples. Missing intervals are not filled with invented readings, and a single initial snapshot yields no change. Matching scope and APFS capacity are used as a comparability check, assuming this is the same Mac.

## V10.1 — Live and Power layout corrections

Live and Power use compact diagnostic layouts instead of inheriting the Overview hero. Live hides the folder field until a custom scope is selected, shows scan status and temporary index allocation alongside the measured free space, and uses separate storage and power traces. Measured free-space dips can include the audit's own scratch database; they are not necessarily user-file changes.

Power defaults to a live controller reading when opened through the local server, with an explicit Saved snapshot switch. A missing or stale live reading is labeled and may fall back to the selected snapshot. Flat health and cycle histories are summarized rather than occupying the first screen; their plots remain available. Charts use fewer visible points, integer cycle ticks, and gaps for missed live intervals. Electrical and snapshot process details remain accessible. No changes to the scanner, server endpoints, recording cadence, or report storage. Pull and restart the existing launcher.

## V10 — interface and live overview

The dashboard has been reorganized around one storage summary and a history chart. The current available and used/unavailable space is refreshed from the existing lightweight filesystem endpoint while Overview is visible (without starting a new file scan). The selected inventory date remains visible and all per-file/category/app details still use that saved inventory. If live readings are stale or unavailable, the overview explicitly falls back to the saved measurement. Usable filesystem capacity is distinct from APFS container accounting.

The overview history control switches among comparable saved APFS snapshots, selective SSD checkpoints, and recorded usable-space observations for the last 24 hours. The sources are not silently combined because their measurement bases can differ. Larger lists, file age/size filters, sorting via table headers, Finder actions, duplicate workflows, the snapshot selector and the existing read-only scanner remain available. Advanced file filters are collapsed by default; file tables have sticky sortable headers and clear sort indicators. Navigation, compact header, light/dark palettes, spacing, and visualization styling have been refreshed.

No server API, scanner, schema, report format, or launcher changes are required. Pull the update and restart your existing launcher to load the new viewer. Existing automated tests plus viewer logic tests cover the new overview, history source switch, file sorting, theme controls, and lack of automatic metadata traversal; real macOS/browser rendering should be reviewed locally.

## V9 — selective checkpoints and continuous lightweight recording

Use the existing launcher after pulling the update. No reinstallation or new commands are required.

**Save data** opens a panel with optional label and independently selectable measurements:
- SSD space (usable capacity and available bytes from statvfs).
- Battery and power (latest controller sample, cycle count, capacity health, charging status, electrical watts and timestamp).
- System load (1/5/15-minute load averages).
- Apps, processes and thermal warnings (one-time process CPU/RSS, relative power scores, and pmset warnings; not per-app watts or actual temperature).
- Specific folder (fresh, metadata-only traversal on the internal Data volume, hard-link deduplication, logical/allocated bytes, file counts, errors, and the 25 largest paths).
- Latest completed Live scan (copies the existing result and baseline comparison, with its own observation timestamp).

The same panel still offers **Save full snapshot**, which runs the existing scanner and saves its complete accessible inventory (JSON plus SQLite index). A checkpoint is deliberately not a full inventory, and does not replace or modify existing reports. Folder checkpoints use a temporary index and a 90-second cooperative deadline, with no whole-home/disk scan permitted. They do not read file contents; permission failures or shared APFS blocks can affect the totals.

**History → Checkpoints** lists, compares and exports separately saved JSONs. Select two records to compare shared fields. Folder/path comparisons require the same scope. For any cleanup, save available SSD space and the specific folder before and after; compare both the observed folder allocation and actual available volume bytes. For Ollama, use its own CLI to remove the exact model, not manual blob deletion. No automatic deletion.

**History → Recorded readings** records a lightweight sample every five seconds while the dashboard's launcher process runs (even if the tab is not visible). It stores usable SSD space, temporary Live index allocation, system load averages, battery charge/cycle/health, power source, charging state, voltage and controller power. Battery capacity health from system_profiler is cached for 15 minutes; controller reads have their own timestamp, and stale/unavailable controller samples are null in the recorder. No repeated process listings or file traversals are needed for recording. Pause/resume persists across launcher restarts. Closing the launcher stops recording; sleep and downtime create gaps. The database is local, append-only with no automatic retention deletion. A second running launcher cannot create a second recorder. Chart ranges: 1/6/24 hours, 7/30 days. Export bucketed chart JSON for the selected range or raw samples for up to 24 hours at a time.

All new files are stored privately in `~/Desktop/Storage Atlas Reports/Diagnostics/` (individual checkpoint JSONs and `telemetry.sqlite`). Keep this directory out of Git and do not share raw file names/process names unintentionally. The dashboard is non-root, only full manual snapshots can request sudo. Historical full-snapshot comparison remains separate and backwards compatible. The audit scanner's schema and version remain unchanged in this dashboard update.

## V6 — snapshot-first workflow (historical baseline)

In the existing clone, **as your normal user**:

```bash
cd ~/Developer/mac-storage && git pull --ff-only && python3 reports.py
```

This creates `~/Desktop/Storage Atlas Reports/` with private permissions, moves valid schema-2 audit JSONs from your Desktop into it without overwriting unrelated files, and copies only unique reports from the old V5 private store. The old store is preserved as a backup. Review any collision messages; conflicting originals stay where they are. No actual scanned files are moved or deleted.

Collect a new snapshot:

```bash
sudo /usr/bin/python3 audit.py --snapshot --model-details
```

Each scan writes a JSON summary and a matching SQLite index into the same folder. This is a full, single-pass inventory of **accessible, unique regular files**; symlinks and duplicate hard links are excluded, allocated and logical sizes are separate, and the current index's temporary file is skipped. Birth dates are collected when available; the modification date is used for age filters. The index has private permissions and belongs to the invoking sudo user. Prior reports/indexes occupy real storage and will be counted in subsequent scans. Keep both files together. `--json` still writes a smaller summary-only report; `--share` remains summary-only because a full path inventory is sensitive.

Open the dashboard **only when needed**, as your normal user:

```bash
python3 app.py
```

The local server reads the report folder and queries the selected SQLite index on demand. No live telemetry or periodic refresh is enabled in V6. Press Refresh to discover new snapshots, stop with Ctrl+C when finished. The standalone `open viewer.html` path has an Import folder button for all JSON summaries, with no server; full-index SQL queries and Finder reveal require the on-demand local viewer. Neither mode uploads private data. Keep actual reports out of GitHub.

### File browser

Search the complete snapshot by path, file type, extension and storage category. Combine arbitrary minimum/maximum size (MiB) and modification ages (days); sort by allocated or logical size, date, name, extension or type, in either direction. Results are paginated, and totals cover all matching records, not merely the page. The index is immutable and queried read-only; the actual file may change after the scan. "No extension" means the name has no suffix, e.g. LICENSE or a Unix executable. Type recognition uses suffixes and limited path heuristics, not file contents.

Reveal explicitly selects an indexed file in Finder with `open -R` (normal user, no shell, no arbitrary path accepted by the endpoint). It verifies the current inode/device and regular-file type; changed/missing files are rejected. Finder is where the user may separately choose to delete items. V6.1 additionally supports opening verified ordinary personal files with their default application and opt-in multi-file Trash actions in the local File Browser.

### Diagnostic snapshots

Every scan records the existing battery health and electrical telemetry plus a one-time process list (RSS, CPU, recognized .app group) and an optional relative power score for up to 100 processes from macOS top. RSS can double-count shared pages; process grouping uses executable bundle paths; missing scores are not zero and group scores may be partial. These are not measured watts per app, cumulative battery drain, or Apple Energy Impact equivalence claims. A historical battery table includes system and battery wattage and power source. Use the report selector to compare saved process snapshots. Thermal warnings and available CPU limits come from pmset; reliable temperature sensors are not assumed, and no temperature is fabricated. All snapshots remain local to JSON.

### V6.1 — duplicates and optional batch Trash

In the local File Browser, **Find duplicates** groups equal-size indexed personal files, samples their contents, then computes full SHA-256 hashes only for sample matches. No new metadata traversal or content reads during ordinary snapshots. Minimum size defaults to 1 MiB and can be changed. Results are capped at 200 groups / 1,000 files and explicitly marked when incomplete; inaccessible or changed files are skipped. Hashing can take time. Results are session-only.

To enable multi-file Trash controls, start the dashboard as your normal user:

```bash
python3 app.py --allow-trash
```

Select files via checkboxes (up to 100), review the exact paths in the confirmation dialog, then confirm. The server uses Finder via AppleScript and never empties Trash or permanently unlinks files. macOS may request Automation permission. Only ordinary single-link regular files under your own home folder are eligible; hidden paths, Library, application bundles, system/external files and the report store are excluded. The live file identity, size and modification time must match the snapshot. No automatic duplicate removal or automatic selection. Failed actions are reported individually; refresh the snapshot after changes. Without the flag, the server rejects Trash requests. The server must not run with sudo.

## V5 — historical workflow (superseded by V6)

In your existing clone, pull and launch the dashboard as your normal user:

```bash
cd ~/Developer/mac-storage && git pull --ff-only && python3 app.py
```

Keep that Terminal window running. It opens a browser on an authenticated random-token loopback URL; no remote connections are accepted. In a second Terminal window, make a scan:

```bash
sudo /usr/bin/python3 ~/Developer/mac-storage/audit.py --model-details --json "$HOME/Desktop/storage-$(date +%Y%m%d-%H%M%S).json"
```

The dashboard discovers completed Desktop reports named `storage-YYYYMMDD-HHMMSS.json` every five seconds while the page is visible. It copies and deduplicates them in `~/Library/Application Support/Storage Atlas/reports/` (private directory; no original reports are changed). Older matching reports are picked up on startup; manually import other filenames. Use `python3 app.py --no-desktop` to disable Desktop discovery. If access to Desktop is denied, grant the normal Terminal process permission or import manually. The permanent store does not depend on browser storage. The latest 30 reports / 100 MiB are displayed; all saved files remain on disk. Stop the server with Ctrl+C, and relaunch it to restore history. No background daemon is installed. Do not run the viewer or Git with sudo.

The standalone `open viewer.html` workflow remains supported with manual imports and browser IndexedDB history. Reports previously saved only in the standalone viewer can be exported as an archive and imported into V5.

### New data

- **File insights:** one additional aggregation during the Python metadata pass, no extra traversal or content reads. File types and case-insensitive extensions, counts, allocated and logical bytes; modification-age buckets (0–30, 30–90, 90–365, 365+ days, future/unknown); type-by-age distribution; personal-category subset and 30 largest older personal files. Unique regular files only, hard links counted once. File types are inferred, not verified by content. Age is modification time, not last access. Up to 2,048 distinct extensions per scope; excess is grouped. Share mode pools unknown extensions and anonymizes paths. Legacy native engine lacks modification timestamps, so use Python for complete age results.
- **Power view:** read-only battery percent, cycle count, system-reported maximum capacity and condition, charging and external-power status, raw capacity estimates, adapter rating, voltage, system load/input, signed battery power and adapter loss. Snapshot stored in each new scan; local viewer can sample live approximately every five seconds when Power view is visible and cache system health for 60 seconds. Live traces are session-only; battery history comes from scan snapshots. Unsupported fields are unavailable. Undocumented ioreg telemetry can be stale or missing; it is not a calibrated wattmeter or a direct USB-C power measurement.
- **History:** free-space, scanned allocation, category, app and retained-folder trends across comparable requested scopes. Missing ranked groups are not assumed to be zero. The old schema-2 reports are compatible; new file and battery fields require a V5 scan.

For a before/after cleanup experiment, run V5 twice using exactly the same profile and permissions, around a manual cleanup. Compare **net APFS free space** with category and file allocation changes; snapshots, clones and background writes can make these differ.

## V4 — native metadata prototype

Use the same `audit.py` command as before. It still defaults to the standard-library Python engine. The experimental C reader is explicitly opt-in and does **not** replace classification, hard-link accounting, APFS reconciliation, or JSON generation. It batches `readdir` / `fstatat(AT_SYMLINK_NOFOLLOW)` metadata calls, using fixed-size buffers and directory-relative lookups. Filtered profiles enumerate names first and stat only included entries. The C path verifies directory identity before entering it; no arbitrary file contents are read.

### Build and benchmark

If the existing macOS developer tools are already present, build **without sudo**:

```bash
cd ~/Developer/mac-storage && git pull --ff-only && /usr/bin/python3 build_native.py
```

This creates a local ignored library and checks the ABI/source fingerprint. It does not install software or require the network. If there is no existing C compiler, continue using Python. Re-run the build command after pulling updates; unchanged native source is reused.

Benchmark both engines on the same requested scope, alternating pair order:

```bash
sudo /usr/bin/python3 ~/Developer/mac-storage/benchmark.py --runs 2
```

This runs four read-only scans, keeps audit details in memory, prints median traversal/wall time, throughput, peak process RSS, and accounting equivalence (including categories, tree, rankings, apps, hardlinks, permission counts). An optional `--json NEW_PATH` writes only aggregate benchmark results. A live filesystem can change between runs; if totals differ, do not interpret the ratio as a like-for-like performance improvement. Run on the same Mac with comparable permissions and workload. Cache effects cannot be eliminated completely.

Try a native audit if the benchmark confirms equivalent accounting:

```bash
sudo /usr/bin/python3 ~/Developer/mac-storage/audit.py --engine native --model-details --json "$HOME/Desktop/storage-$(date +%Y%m%d-%H%M%S).json"
```

Only use sudo after reviewing pulled source and building the library as your normal user. The native reader is fail-closed if missing, stale or incompatible; select `--engine python` (or omit the flag) to use the baseline. JSON retains schema 2, and the viewer identifies engine, strategy, batches, and records.

### Current measurements (Linux synthetic fixture, not M4)

On a 50,000-file fixture, three alternating pairs produced matching accounting in every pair. Final medians: Python 0.470 s vs C-backed 0.410 s traversal (1.146x ratio); peak process RSS around 17.1 vs 18.2 MiB. The first iteration showed a much smaller difference. These are local synthetic results, not a claim of APFS performance or a guaranteed speedup. The larger improvement opportunity is an APFS-native bulk-attribute reader using `getattrlistbulk`, whose allocation, identity and mount handling semantics still require real macOS parity tests. V4 deliberately uses ordinary stat metadata for accuracy.

The V1 baseline can be extracted without changing your branch:

```bash
git -C ~/Developer/mac-storage show 2286054686ed16c9e289507f07ca5e99f7bd836b:mac_storage_audit.py > ~/Downloads/mac_storage_audit_v1.py
```

Optional flags:

- `--profile cleanup` (or `--skip-system`): focus on user files, apps and selected shared directories.
- `--profile developer`: scan known developer locations and common project directories; this can miss projects elsewhere.
- `--profile custom --include Users/synthetic/Developer`: select root-relative paths; repeat `--include` as needed.
- `--model-details`: explicitly read small known Ollama manifest JSON files (not model weights) and estimate referenced allocated blob sizes. Model totals can overlap.
- `--progress 2`: heartbeat interval in seconds; default 2. Use 0 to suppress recurring progress.
- `--slow 0.5`: log individual metadata operations taking at least 0.5 seconds.
- `--compare ~/Desktop/storage-v2.json`: compare a new scan with an earlier V2 JSON report; comparisons require the same requested scope.
- `--share`: redact paths and app/model names. Per-run anonymized IDs prevent path-level diffs.

## V3.1 — Storage Atlas

Pull the latest source into the existing clone and open the viewer:

```bash
cd ~/Developer/mac-storage && git pull --ff-only && open viewer.html
```

Choose an existing schema-2 JSON report, or drag and drop it onto the page. No new scan is needed. To collect a fresh report, use the scanner command above; add `--model-details` if you also want Ollama reference sizes.

The standalone HTML runs entirely in the browser with no server, installation, external libraries, analytics, or network requests. V3.1 has a compact collapsible sidebar, flat dashboard, and **local scan history**. Imported reports are saved automatically in IndexedDB when supported by the browser. Your JSON files are never modified. Do not publish reports or history archives: they can contain personal path names.

### Track storage changes

1. Import your existing JSON report into the viewer.
2. After manually cleaning up your Mac, run the existing scanner command to create a new JSON report.
3. Import the new JSON. The Overview selects the newest scan and shows the net free-space change compared with the nearest earlier scan with matching requested scope. Open History to see chronological changes, or Compare scans for category/app/path differences.

History saves up to 30 reports / 100 MiB of report input (50 MiB per report) and never silently evicts earlier reports. Use **Export history** to download a private archive, or remove old snapshots using **Forget**. **Pause saving** prevents persistence of future imports but doesn't remove prior saved history. Forget/Forget all only remove viewer history, not your original JSON or scanned files. If your browser restricts IndexedDB for local HTML files, imports work for the current session and can be exported as a portable archive. For persistent history, use the same browser and file location; browser data can be cleared or evicted. The standalone viewer remains read-only relative to scanned files.

Free-space change means the net change in APFS container availability, not the amount of file data you personally deleted. Scan allocation can differ from true space reclaimed because of snapshots, clones, protected paths and other writes. Comparisons assume the same disk when scope and reported container capacity match; the report cannot prove disk identity.

- **Overview:** APFS container, free space, volume and snapshot metadata, disjoint categories, top-level groups, report integrity.
- **Explorer:** zoomable proportional treemap, expandable folder tree, connected hierarchy, category view, search, and allocated/logical size switch. The bounded report retains only selected folders and ranked files; unrepresented entries remain aggregated rather than invented.
- **Applications:** attributable app, data, cache, extension and model components and retained source paths.
- **Files & rankings:** searchable, sortable file and folder rankings, dependencies, caches and development locations.
- **Cleanup advisor:** ranked candidates and risk groups, advisory only. No deletion, automatic cleanup, or claimed recoverable capacity.
- **Models & tools:** model inventory, dependency types, developer and AI locations.
- **Performance:** traversal time, memory, CPU, throughput, sampled time series, slow operations, and access errors.
- **History:** local snapshots, free-space and scanned-allocation trends, previous-scan deltas, portable archive, local-history controls.
- **Compare scans:** load two or more reports, choose a baseline, and examine storage/scan differences for comparable scopes. Only matching retained paths are measured; absence from the bounded tree is not evidence of deletion.

The standalone viewer is strictly read-only relative to the audited files; the optional V6.1 local server provides explicit opt-in Finder Trash actions. It never searches the live filesystem or requests elevated access; copying a path is explicitly user-initiated. APFS reconciliation and app attribution retain the scanner's limitations. A matching requested scope alone does not guarantee equal access permissions or filesystem state. V4 reports still use schema version 2 and remain compatible with V2/V3 viewers.

## Data contract

Schema version 2 JSON includes integer-byte summary metrics, scope, APFS allocation, mutually exclusive categories, bounded hierarchy, ranked app footprints, dependency and cleanup groups, error counts and examples, model names, and performance data. The default tree retains up to 1,500 directories (plus the root) with at least 4 MiB allocated; the remainder is included in each node's `other` field, so the tree reconciles.

Performance includes scan time, total time up through report aggregation, CPU user/system time, process peak RSS, entries/sec, periodic heartbeat samples, slow-operation locations, per-operation timings and top-level folder timings. Live samples are approximate. APFS metadata duration is recorded separately. Time to serialize/write the output itself is not included in total_seconds; use external timing for end-to-end benchmarks.

## Safety and limitations

- Scanning uses directory and file metadata; optional manifest reads are bounded. The scanner never deletes or modifies scanned files. It writes only an explicitly requested new JSON report.
- Full Disk Access and administrator access do not bypass every macOS protection. Partial scans never reconcile to full Data-volume usage.
- Hard links are counted once at the first encountered path. Clones, snapshots, filesystem metadata, protected data and live changes can create residuals. Allocated block counts are not guaranteed reclaimable space.
- App associations and cleanup candidates are heuristic. `review` means inspect, not delete. `regenerable` means usually reconstructable, subject to verification. No automatic cleanup.
- Reports contain local filenames and paths by default; never commit your real reports to GitHub.
- Python scanner core is tested against synthetic fixtures in Linux; actual macOS behavior needs on-device validation.

## Tests

```bash
python3 -m unittest -v test_audit_v2.py test_v5.py test_v6.py test_cleanup_actions.py test_v7.py
# After building native reader:
python3 -m unittest -v test_native.py
```

Tests use temporary synthetic files only, including mocked APFS metadata and a simulated blocked filesystem call. On-device benchmarking of V1 vs V2 should use the same root, full profile, permissions, workload and repeated alternating runs; filesystem caching and changing directories can affect timings. V2 instrumentation has overhead.

Optional viewer logic test (requires Node.js for development only, not for using the viewer):

```bash
node test_viewer.cjs
```

This runs all view-rendering paths using a minimal DOM stand-in and a synthetic report generated by the real scanner. It checks accounting invariants, treemap areas, sidebar state, comparisons, local-history state, restore, archive import, deduplication, pause/forget and storage-unavailable fallback. IndexedDB transactions and the DOM are simulated; this does not substitute for real browser persistence or layout testing.

## Roadmap

1. V1 baseline and V2 scanner (completed).
2. V3.1 standalone viewer, scan comparisons and local history (implemented; browser visual/persistence QA on macOS pending).
3. V4: C-backed batched metadata and benchmark (implemented; macOS parity/performance pending).
4. V5: Python file analytics, battery diagnostics, local dashboard and permanent reports (implemented; macOS battery and real-browser validation pending).
5. Evaluate future additions using actual on-device reports. Keep the JSON contract stable.
