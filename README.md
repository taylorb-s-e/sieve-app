# Sieve

Sieve reads a server log and surfaces the suspicious parts in plain English.
Pick a log file, and Sieve shows a numbered list of findings with a severity,
a full report for each one, and the exact log lines behind it. Export the
results as a text report or JSON.

![Sieve dashboard](docs/screenshot.png)

It understands two kinds of logs:

| Log type | What Sieve looks for |
|---|---|
| **Logins (SSH)** | Repeated failed logins, many usernames tried from one address, a login that succeeds after many failures |
| **Website visits (Apache)** | Requests for sensitive files (`/.env`, `/.git/config`), directory traversal (`../`), bursts of 404s |

The analysis engine lives in `backend/`. The desktop app in `app/` wraps it:
Python with [pywebview](https://pywebview.flowrl.com/) for the window, plus
plain HTML/CSS/JS for the interface.

## Run from source

Needs Python 3.13.

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m app.main
```

On Windows use `.venv\Scripts\` in place of `.venv/bin/`.

Sample logs to try are in `samples/`.

## Run the tests

```bash
python -m unittest discover -s tests -t .
```

## Get the builds

GitHub Actions builds both apps on every push to `main` or `sieve-app`
(`.github/workflows/build.yml`). Open the latest run under **Actions** and
download:

- **Sieve-mac**: a zip holding `Sieve.app` (Apple Silicon)
- **Sieve-windows**: `Sieve.exe`

To build locally on the machine you're on:

```bash
.venv/bin/pyinstaller build/sieve.spec --noconfirm
```

The output goes to `dist/`.

## First launch

The apps aren't signed, so each OS asks once:

- **Mac:** right-click `Sieve.app` → **Open** → **Open**.
- **Windows:** if SmartScreen appears, click **More info** → **Run anyway**.

## Windows look-check list

Sieve should look the same on Windows as on Mac, apart from the window
buttons. On a Windows machine, check:

- [ ] Text is in **Inter** (rounded "a", "g"), and log lines are in **JetBrains Mono**
- [ ] Colors match the Mac build: graphite background, blue accent, red/orange/cyan severities
- [ ] The **title bar is dark**, not white
- [ ] No grey scrollbars appear anywhere
- [ ] The activity chart scrolls with the mouse wheel and by click-and-drag
- [ ] The analyzing animation (steps flying into the basin) is smooth
- [ ] Export saves a `.txt` and a `.json`, and **Show in Explorer** opens the folder

## Development

`python -m app.devserver` serves the interface at http://localhost:8765 using
the real backend, so you can work on it in a browser. Add
`?sample=samples/access-sample.txt` to the URL to pick which sample
**Choose File…** loads.

## Credits

Fonts: Inter and JetBrains Mono, both under the SIL Open Font License
(`app/ui/fonts/`).
