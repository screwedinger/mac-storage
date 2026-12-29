# mac-storage-audit

A read-only, offline macOS disk-usage scanner. V1 is retained unchanged in Git history as a performance baseline; the active scanner is always `audit.py`. V2 adds structured reporting and live diagnostics. V3, **Storage Atlas**, adds a standalone interactive viewer for those reports without changing the scanner. No third-party Python packages are required, and no deletion or network access is performed.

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

## V3 — Storage Atlas

Pull the latest source into the existing clone and open the viewer:

```bash
cd ~/Developer/mac-storage && git pull --ff-only && open viewer.html
```

Choose an existing schema-2 JSON report, or drag and drop it onto the page. No new scan is needed. To collect a fresh report, use the scanner command above; add `--model-details` if you also want Ollama reference sizes.

The standalone HTML runs entirely in the browser with no server, installation, external libraries, analytics, or network requests. Reports are read into memory from your explicit file selection and are not persisted by the viewer. Reloading clears them. Do not publish reports: they can contain personal path names.

- **Overview:** APFS container, free space, volume and snapshot metadata, disjoint categories, top-level groups, report integrity.
- **Explorer:** zoomable proportional treemap, expandable folder tree, connected hierarchy, category view, search, and allocated/logical size switch. The bounded report retains only selected folders and ranked files; unrepresented entries remain aggregated rather than invented.
- **Applications:** attributable app, data, cache, extension and model components and retained source paths.
- **Files & rankings:** searchable, sortable file and folder rankings, dependencies, caches and development locations.
- **Cleanup advisor:** ranked candidates and risk groups, advisory only. No deletion, automatic cleanup, or claimed recoverable capacity.
- **Models & tools:** model inventory, dependency types, developer and AI locations.
- **Performance:** traversal time, memory, CPU, throughput, sampled time series, slow operations, and access errors.
- **Compare scans:** load two or more reports, choose a baseline, and examine storage/scan differences for comparable scopes. Only matching retained paths are compared; absence from the bounded tree is not evidence of deletion.

The viewer is strictly read-only relative to the audited files. It never searches the live filesystem or requests elevated access; copying a path is explicitly user-initiated. APFS reconciliation and app attribution retain the scanner's limitations. A matching requested scope alone does not guarantee equal access permissions or filesystem state. The scanner remains version 2.0.0; V3 refers to the viewer/project release.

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
python3 -m unittest -v test_audit_v2.py
```

Tests use temporary synthetic files only, including mocked APFS metadata and a simulated blocked filesystem call. On-device benchmarking of V1 vs V2 should use the same root, full profile, permissions, workload and repeated alternating runs; filesystem caching and changing directories can affect timings. V2 instrumentation has overhead.

Optional viewer logic test (requires Node.js for development only, not for using the viewer):

```bash
node test_viewer.cjs
```

This runs all view-rendering paths using a minimal DOM stand-in and a synthetic report generated by the real scanner. It checks the accounting invariants, treemap areas, comparison and invalid schema/scope behavior. It does not substitute for full browser layout testing.

## Roadmap

1. V1 baseline and V2 scanner (completed).
2. V3 standalone viewer and scan comparisons (completed; browser visual QA on macOS pending).
3. After benchmarking real scans, consider a native macOS C/Swift bulk-metadata scanner. Keep the JSON contract stable.
