# Sieve: Log Analysis Reader Desktop App Design

Date: 2026-12-02
Status: Draft, awaiting approval

## 1. Intent

A desktop app for a cybersecurity class (IS 401 final project). It wraps an existing Python log analyzer that a classmate wrote (`backend/`) in a clean, dark, Apple-style interface so that **a non-technical person** can:

1. Choose a log file and its format.
2. Run the analysis.
3. See a numbered list of suspicious findings with severity.
4. Open any finding for a detailed, plain-English report.
5. Export results to a TXT or JSON file.

Supported logs are what the backend already handles:

- **Authentication (OpenSSH, traditional syslog):** repeated failed logins, many usernames from one address, login success after repeated failures.
- **Web access (Apache Combined):** sensitive-file probing (`/.env`, `/.git/config`), directory traversal (`..`), many distinct 404s from one IP in a time window.

The owner's priorities, in their words: clean UI, Apple design principles, "serious security tool" feel, and **nothing choppy: everything smooth and seamless.** It must run on Mac and Windows, and the Windows build must look the same as the Mac build except for the OS window buttons.

## 2. Goals, non-goals, anti-goals

**Goals**
- Every requirement in section 1, end to end, on macOS and Windows.
- A Mac `.app` and a Windows `.exe` built from one codebase.
- Visual result matches the approved mockups (section 6).
- Plain language throughout. Technical terms get a hover definition.

**Non-goals**
- No changes to detection logic, thresholds, or severities. `backend/` is not edited.
- No new log formats.
- No light mode, settings screen, auto-update, code signing, or accounts.

**Anti-goals (a failure even if it technically works)**
- Choppy or janky motion: layout jumps, flashes of unstyled content, stutter on scroll.
- Windows looking different from Mac beyond the title-bar buttons.
- Invented numbers: no "risk score", no fake progress percentage, no chart value that isn't derived from the backend result or the log file.
- Jargon shown to the user without explanation.

## 3. Constraints

- **Backend is fixed.** Public entry point: `backend.analyze_log(file_path, log_type)` with `log_type` in `{"ssh", "apache_combined"}`. Returns a dict with `findings`, `warnings`, `skipped_records`, `file_path`, `log_type`, `synthetic`. Pure standard library, Python 3.13 on the dev Mac. All 7 existing test files pass with `python3 -m unittest tests/<file>.py` (run per file; `discover` fails because `tests/` has no `__init__.py`).
- Each finding has `id`, `title`, `severity` (`high|medium|low`), `explanation`, `why_it_matters`, `suggested_next_step`, `source_ip`, `usernames`, `first_seen`, `last_seen` (ISO strings), and `evidence` (a list of `{line_number, text}`). **Evidence entries have no timestamps**, which matters for the charts (section 7.2).
- SSH timestamps have no timezone and get their year inferred. Apache timestamps carry a UTC offset. Show both in the log's own recorded clock time, with no conversion.
- `.gitignore` ignores `*.log`, `*.app`, `*.exe`, and `dist/`. Sample log files must use a different extension (`.txt`) or get a `!` exception.
- Git on the dev Mac is currently blocked until the owner runs `sudo xcodebuild -license accept`.
- The app must work offline: no CDN fonts or scripts at runtime.
- The repo currently lives on Bitbucket. The Windows build uses GitHub Actions, so the owner must create a GitHub repo (and clear that with the classmate) before the `.exe` can be produced.

## 4. Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| **Python + pywebview** (HTML/CSS/JS UI in the OS web view, Python API bridge) | Mockups become the real UI. Calls the backend in-process. Small download. Safari engine on Mac and Edge/Chromium engine on Windows, so CSS must avoid engine-specific features. | **Chosen** |
| Electron + Python sidecar | Same engine on both OSes, but a ~150 MB download and Node and Python bundled together. Too many moving parts for a class project. | Rejected |
| PySide6 / Qt | Native widgets, but every screen gets rebuilt in Qt styling. Hard to match the glows, track charts, and smooth horizontal scrolling. Risk of a dated look. | Rejected |

The owner accepted pywebview on the condition that **Windows looks the same as Mac apart from the window buttons.** How that's guaranteed is in section 8.

## 5. Architecture

```
backend/                (classmate's code, untouched)
app/
  main.py               creates the pywebview window, wires the API
  api.py                class exposed to JS: pick_file, detect_type, analyze, export, recent_*
  timeline.py           line_number -> timestamp map; per-hour/per-day buckets
  detect.py             guesses ssh vs apache_combined from the first lines
  exporter.py           TXT and JSON writers
  recent.py             recent-files list in the user config dir
  ui/
    index.html
    styles.css          design tokens + components
    app.js              screens, routing, charts, motion (vanilla JS, no build step)
    fonts/Inter-*.woff2 + OFL.txt
samples/                synthetic demo logs (.txt), at least one per rule
tests/test_app_*.py     tests for timeline, detect, exporter, api
build/                  PyInstaller spec(s), app icon
.github/workflows/build.yml   builds .app (macos-latest) and .exe (windows-latest), uploads artifacts
```

- **Bridge:** JS calls `window.pywebview.api.<method>()`, which returns a Promise. `analyze` returns one JSON payload with everything the UI needs (section 7), so the UI renders from a single object.
- **Threading:** pywebview runs API calls off the UI thread, so the window never freezes during analysis.
- **No server, no network.**

## 6. Screens (approved mockups)

Mockup files live in `.superpowers/brainstorm/41824-1796259986/content/`. The approved versions are `layout-v5.html` (dashboard plus scroll behavior), `layout-v6.html` (report, using its **Full page** mode), and `layout-v7.html` (start flow). These are the visual reference: match them.

### 6.1 Global shell
- Left sidebar (220 px, translucent graphite):
  - **Overview:** Dashboard, All findings (count).
  - **Severity:** High / Medium / Low with colored dots and counts. These filter the findings table.
  - **File:** New analysis…, Export…
  - **Recent:** last 5 analyzed files with dates. Clicking one re-runs the analysis. If the file is gone, show a gentle message.
  - **Footer:** current file name, log type, lines read, lines skipped.
- Before any analysis, Dashboard and All findings are disabled (dimmed).

### 6.2 Start flow (`layout-v7.html`)
1. **Pick:** headline "Check a log for trouble". A drop zone accepts drag-and-drop or "Choose File…" (native open dialog).
2. **Type:** the file card (name, folder, line count, size, "Change…"). Two type cards: **Logins (SSH)** and **Website visits (Apache)**, each with a one-line description and a sample line. The app pre-selects its guess (`detect.py`) and labels it "Detected from the first lines". The user can switch. **The user's choice is what gets sent to the backend.**
3. **Analyzing:** an indeterminate spinning ring (no percentage; see anti-goals) plus a 4-step checklist that ticks through. Stay on screen for **at least ~1 s** so it never flashes.
4. **Result:** the findings count animates up, High/Med/Low pills appear, then the "Open dashboard" button. If lines were skipped, add the note "N lines couldn't be read and were skipped."
- **Zero findings:** a calm "Nothing suspicious found" result, still showing lines read/skipped and still exportable.
- **Total failure** (every line rejected, or the file can't be opened): a plain message. If every line failed, suggest the other log type, with a one-click "Try as Website visits / Logins".

### 6.3 Dashboard (`layout-v5.html`)
Top bar: "Dashboard", "Analyzed just now", buttons **New analysis** and **Export…** (primary blue).

1. **Four tiles:**
   - Findings (count + "across N addresses")
   - Highest severity (word in its color + "N finding(s) need review")
   - Third tile:
     - SSH: **Accounts involved** (distinct usernames across findings; first three names + "+N")
     - Apache: **Pages involved** (distinct request paths across findings' evidence)
   - Time span (from the earliest `first_seen` to the latest `last_seen`, in hours or days, with a date range)
2. **"When suspicious activity happened"** (track-column chart):
   - Days/Hours segmented control.
   - **Days:** one column per calendar day across the file's finding range, with the busiest highlighted and a label above it.
   - **Clicking a day** switches to Hours positioned at that day.
   - **Hours:** continuous hourly columns across all days, with the day name at each midnight and ‹ › to glide a day at a time. The day label updates while scrolling.
   - **Scrolling** (must work, verified with a real trackpad):
     - Native horizontal scrolling for two-finger trackpad swipes (OS momentum).
     - Vertical mouse wheel converted into an eased horizontal glide.
     - Mouse click-and-drag as a fallback, which must not trigger the day click.
     - Edge fades where more content exists, and a thin position bar underneath.
   - Hover any column for "date/time · N events".
   - Columns animate up on load and on mode change.
3. **Top sources:** horizontal track bars, top 5 source IPs by evidence-line count, each colored by the worst severity among that IP's findings.
4. **Severity over time** (heat strip):
   - One row per day, 24 hourly squares.
   - Each square's color is the worst severity with evidence in that hour (red/orange/blue, or gray for none). Opacity scales with event count. High squares glow.
   - **The rows follow the days currently visible in the activity chart** (max 10 rows).
   - Includes a legend and a hover tooltip.
5. **Suspicious findings table:**
   - Columns: #, What happened, From, When (first_seen), Severity pill, chevron.
   - Numbered 1..N in backend order (source-line order).
   - The severity sidebar filters it; numbers stay the original numbers.
   - Clicking a row opens the report.
6. **Skipped lines:** if any, a collapsible section at the bottom listing line number + message.

### 6.4 Finding report: full page (`layout-v6.html`, Full page mode)
Replaces the main area (the sidebar stays). Slides in with the standard easing.

- **Toolbar:** back/close (✕, Esc), "Finding X of N", ↑ / ↓ (also keyboard arrows), Copy (report text to clipboard), Export…
- **Header:** severity badge, title, time range.
- **Facts row:** From (IP), Accounts (SSH) or Page(s) (Apache), Lasted, Log lines (evidence count).
- **Three sections, each with a small line icon** (SVG, no emoji):
  - What happened = `explanation`
  - Why it matters = `why_it_matters`
  - What to do next = `suggested_next_step`
- **Glossary hovers:** dotted-underline terms in report text with a short plain-English definition. The minimum set is: IP address, SSH, username, HTTP status, 404, sensitive file, `.env`, `.git/config`, directory traversal / `..`. Matching is done in the UI, case-insensitively, on whole words.
- **Evidence from the log:**
  - Monospace with line numbers.
  - Evidence lines are highlighted (yellow tint plus a left bar).
  - Unrelated lines that fall *between* evidence lines are shown dimmed for context (backend comment: unrelated lines must stay unhighlighted).
  - If the gap between two evidence lines is more than 3 lines, collapse it to "⋯ N lines hidden" (click to expand).
  - Horizontal scroll for long lines.
- Switching findings with ↑/↓ cross-fades the content (~200 ms).

### 6.5 Export
- A small sheet: **Format** (Text report `.txt` / Data `.json`) and **Include** (All findings / Only this finding, the second shown only from a report).
- Then the native Save dialog, with a default name like `auth-findings-2026-12-02.txt`.
- **TXT:** human-readable. Header (file, log type, analyzed-at, counts by severity, skipped lines), then each finding numbered with severity, title, time range, from, accounts/pages, the three sections, and evidence lines with line numbers, then the skipped-lines list.
- **JSON:** the backend result dict unchanged under `"result"`, plus `"exported_at"`, `"app_version"`, and `"scope"`. With "only this finding", `findings` contains just that one.
- Show a success toast with "Show in Finder / Show in Explorer".

## 7. Data the UI needs beyond the backend

### 7.1 Analyze payload
`api.analyze(path, log_type)` returns:

```
{
  result: <backend dict>,
  file: { name, folder, size_bytes, line_count },
  timeline: {
    by_line: { "<line_number>": "<iso timestamp>" },   // for evidence lines only
    days:  [ { date, total, by_hour: [24 ints], worst_by_hour: [24 of 0-3] } ],
  },
  top_sources: [ { ip, lines, worst } ],
  stats: { addresses, accounts_or_pages: [...], span_start, span_end, highest }
}
```

### 7.2 Timestamps for evidence lines (`timeline.py`)
Evidence carries only line numbers and text. **The timestamp of each evidence line is recovered by re-reading the file with the backend's own parsers** (`parse_ssh_line` with one `SyslogTimestampResolver` for the whole file, or `parse_apache_line`), using the exact pass structure `analyzer.py` uses, so year inference matches. The result is a `line_number → timestamp` map. Lines that fail to parse are skipped.

- **"Events"** in charts = evidence lines (deduplicated by line number across findings).
- **Hour/day buckets** use the log's recorded local clock time (Apache keeps its own offset, with no conversion to the viewer's timezone).
- **Day range:** from the first to the last day containing evidence. Empty days in between are included as zero columns.

### 7.3 Type detection (`detect.py`)
Read up to the first 50 non-blank lines. Count how many parse successfully with each parser. If SSH parsing returns `None` (a valid syslog line that isn't sshd), count it as an SSH match. Pick the higher count. If both are 0, pre-select nothing and show "We couldn't tell. Pick one."

## 8. Visual system and cross-platform sameness

**Tokens** (Apple dark system colors):
- `--bg #1c1c1e`, `--side rgba(44,44,46,.72)`, `--card #2c2c2e`, `--line #3a3a3c`
- Text: `#f5f5f7`, `#aeaeb2`, `#8e8e93`, `#636366`
- `--accent #0a84ff`
- Severity: `--high #ff453a`, `--med #ff9f0a`, `--low #64d2ff`
- `--ok #30d158`, evidence highlight: silver (section 8a)

**Type:**
- Bundled **Inter** (400/500/600/700) for all UI text on both OSes. **Not San Francisco:** its license doesn't allow use on Windows.
- Bundled **JetBrains Mono** (OFL) for log lines and IPs.
- Include the license files.

**Shape and motion:**
- Card radius 14, pill radius 99, control radius 7–8.
- One easing curve `cubic-bezier(.2,.8,.2,1)`.
- Durations: 200 ms (hover/fade), 350–450 ms (panels, segmented thumb), 700 ms (chart growth).
- Animate only `transform`, `opacity`, `height` on chart fills, and `stroke-dashoffset`. No layout-thrashing animations.
- Honor `prefers-reduced-motion` (drop to near-instant).

**Sameness rules (how the Windows = Mac promise is kept):**
- All UI controls are custom HTML/CSS. Only the file Open/Save dialogs and the title-bar buttons are native.
- No system fonts anywhere. Fonts come from the bundled files.
- Hide native scrollbars (`scrollbar-width:none` + `::-webkit-scrollbar{display:none}`) and use the custom position bar where a scroll indicator is needed.
- Use both `mask-image` and `-webkit-mask-image`, and `backdrop-filter` with `-webkit-backdrop-filter`.
- **The title bar must be dark on both OSes:**
  - macOS: force the dark appearance for the window.
  - Windows: enable the immersive dark title bar via DWM.
  - The window background color is `#1c1c1e`, so there is no white flash before the page paints.
- Minimum window size: 1100 × 720. Default: 1280 × 820.
- The red/yellow/green dots drawn inside the mockups are **not** part of the real UI. The native title bar supplies the window buttons.
- **Accepted, unavoidable difference:** OS-level text anti-aliasing.

## 8a. Brand: Sieve

The app is named **Sieve**. The name comes from the owner's idea of a basin that holds and sifts "memories", loosely inspired by the Pensieve (a shallow carved stone basin with runes around the rim, holding swirling silvery memories you peer into). The magic is **slight. The app stays corporate.** No Harry Potter names, fonts, rune alphabets, logos, or imagery appear anywhere, for professionalism and to avoid copyright and trademark problems.

Approved reference: `layout-v10.html` (start flow + branding). Elements to carry from `layout-v9.html`: the row shimmer, the report "surface" transition, and the motes.

- **Tokens:** `--silver #dfe5ee`, `--silver2 #9aa6b8`, `--mist rgba(214,224,240,.10)`. Silver is for magic accents only. Actions stay Apple blue, and severity colors are unchanged.
- **Logo (option A):** a shallow basin seen from the side, on a short stand, with a dotted carved band below the rim and silver mist in the bowl. Silver wisps rise and fade in a slow loop. Silver gradient strokes with a soft glow. Used in:
  - The sidebar brand: logo + "Sieve" + "Log analysis".
  - The drop zone icon.
  - The app/dock icon. Make a static version on a dark rounded-square tile.
- **Start screen:**
  - Small uppercase "SIEVE" tagline, headline "Every log holds memories.", subline "Pick a log file. Sieve surfaces the ones that matter, in plain English."
  - A faint silver radial mist drifts behind it.
  - About 45 silver motes drift slowly upward and twinkle (canvas).
- **Analyzing screen (`layout-v11.html`):**
  - Title + "Sifting N lines", then the 4-step checklist, with a large top-down oval basin below it: carved dotted rim, silver mist, two counter-rotating swirls.
  - Each step glows while running, then lifts off as a silver strand of text. It arcs and drifts down into the basin, blurring and shrinking as it goes.
  - The basin surface ripples where it lands, and the step's text keeps slowly circling inside the basin as a faint memory.
  - The checklist row collapses away.
  - After all four steps, the basin flares, then the result screen appears.
  - **Timing:** about 1.1 s of flight per step, so the screen runs about 5 s total. If the real analysis is slower, steps wait for it. If it's faster, the animation still plays out.
  - The animation replaces the indeterminate ring from section 6.2.
- **Result:** silver strands rise and fade into the findings count, which has a soft silver glow. Text reads "suspicious findings surfaced".
- **Evidence highlight:** silver "memory" glow instead of yellow: a silver gradient tint, a 3 px silver left bar, and silver text with a faint glow.
- **Findings table rows:** a soft silver shimmer sweeps across a row on hover (about 0.9 s).
- **Opening a report:** the content surfaces from blur (opacity 0 + blur 10 px + 10 px offset, settling to sharp in about 0.7 s).
- **Everything magic is off under `prefers-reduced-motion`.** Wording elsewhere stays plain. The magic is visual, not in the language.

## 9. Builds

- **PyInstaller.** The Mac `.app` is built locally on the owner's Mac and by CI on `macos-latest`. The Windows `.exe` is built by GitHub Actions on `windows-latest`, single-file. Both are uploaded as workflow artifacts on every push to `main` and on manual dispatch.
- **Unsigned:**
  - Mac users right-click → Open the first time.
  - Windows shows a SmartScreen "More info → Run anyway".
  - Both get documented in the README.
- **Windows relies on the Edge WebView2 runtime,** which is preinstalled on Windows 10/11.
- The README gets replaced (it's currently Bitbucket template text plus stray characters) with: what it is, how to run from source (`pip install -r requirements.txt`, `python -m app.main`), how to get the builds, the first-launch warnings, and the Windows look-check list.

## 10. Testing

- The existing backend tests keep passing, unchanged.
- **New unittest files for:**
  - `timeline.py`: SSH year rollover, Apache offsets, dedup across findings, empty days included.
  - `detect.py`: SSH, Apache, mixed, and empty files.
  - `exporter.py`: TXT contents, JSON round-trip, "only this finding".
  - `api.analyze` payload shape against the sample logs.
- **`samples/`:** synthetic logs that trigger every rule at every severity the backend can produce (including a SSH success after ≥10 failures for High, and an Apache sensitive file with a 2xx for Medium). They also include a few malformed lines and span several days so the scroll chart has something to scroll.
- **Manual UI check on Mac** (owner, with a real trackpad):
  - The full flow.
  - Two-finger horizontal scroll on the chart.
  - Wheel and drag.
  - Keyboard ↑/↓/Esc.
  - Export both formats.
- **Windows look-check** (anyone with a Windows PC, once the `.exe` exists): a short checklist in the README comparing fonts, colors, title bar, scroll, and animations against the Mac build.

## 10a. Schedule and priority (owner)
- **Due Friday 2026-12-04. Target: finished the night of 2026-12-02.**
- **The Windows `.exe` is required by the deadline.** GitHub repo + Actions setup happens early in the build, right after the app first runs end to end, not at the very end, so CI failures surface while there's time.
- If time runs short, build in this order and cut from the bottom:
  1. Analysis flow + findings table + full-page report + export (the assignment requirements).
  2. CI producing `.app` + `.exe`.
  3. Dashboard charts (activity scroll chart, top sources, heat strip).
  4. Glossary hovers, recent files, collapsed context gaps.
- This is the **only interface** in the repo, so shared files (README, `.gitignore`, `requirements.txt`, workflows) may be changed freely.
- The Mac build targets **Apple Silicon (arm64)** (designer call).

## 11. Decided by the owner
- Dark, "serious security tool" mood.
- Graphite (Apple macOS dark) colors and sidebar from direction B. Dashboard data layout from direction A.
- Charts in the Portfolio-dashboard style (rounded columns in faint tracks, one highlighted with a label).
- Severity summary as a heat strip.
- The activity chart spans multiple days and scrolls with trackpad/wheel.
- The report opens as a **full page**.
- The start flow as in v7.
- pywebview, on the condition of Windows/Mac visual sameness.
- Deliverables: Mac `.app` + Windows `.exe`. The `.exe` comes from GitHub Actions.

## 12. Calls made by the designer (owner may override)
- (App name set by owner: **Sieve**, see section 8a.)
- Export sheet with format + scope. JSON wraps the unchanged backend result.
- Format auto-detect only pre-selects. The user's choice is final.
- "Events" = evidence lines. Days/hours use the log's own clock.
- Accounts tile becomes "Pages involved" for Apache logs.
- The Recent files list (last 5).
- Context lines between evidence, with gaps over 3 lines collapsed.
- Glossary term list (section 6.4).
- Inter + JetBrains Mono, bundled.
- Indeterminate progress with a ~1 s minimum display.
- README replaced.

## 13. Left to the builder
- Exact pywebview / PyInstaller versions (pin them in `requirements.txt`). Exact dark-title-bar calls per OS.
- Internal JS structure, as long as there's no build step and no runtime network.
- App icon design (simple, in the accent color).
- Wording of empty/error states, within the plain-language rule.
