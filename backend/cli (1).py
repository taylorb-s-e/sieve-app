"""Log reader CLI with a replaceable analysis function."""

import json
from pathlib import Path

from backend import analyze_log


def backend_analyze(path, log_format):
    import backend.findings
    print("Using findings file:", backend.findings.__file__)

    backend_formats = {
        "openssh": "ssh",
        "authentication": "ssh",
        "apache combined": "apache_combined",
        "web": "apache_combined",
    }

    choice = log_format.strip().lower()
    if choice not in backend_formats:
        raise ValueError("Unknown log format. Choose OpenSSH or Apache Combined.")

    return analyze_log(path, backend_formats[choice])


def demo_analyze(path, log_format):
    """Return synthetic examples for demonstration mode."""
    if not path.read_text(encoding="utf-8").strip():
        return []

    examples = {
        "authentication": (
            "Repeated failed logins",
            "High",
            "Review authentication events and investigate the source.",
        ),
        "web": (
            "Sensitive-file probing",
            "Medium",
            "Review requests for sensitive files and verify access restrictions.",
        ),
    }
    title, severity, detail = examples[log_format]
    return [{
        "title": title,
        "severity": severity,
        "detail": detail,
        "synthetic": True,
    }]


def main(analyze=backend_analyze):
    path = None
    log_format = None
    findings = None
    warnings = []
    skipped_records = 0

    while True:
        print("\nWELCOME TO SIEVE")

        print(f'File: {path or "Not selected"} | Format: {log_format or "Not selected"}')
        print(
            "1. Select log file\n"
            "2. Select log format\n"
            "3. Run analysis\n"
            "4. View findings\n"
            "5. Export report\n"
            "6. Exit"
        )
        choice = input("Choice: ").strip()

        try:
            if choice == "1":
                candidate = Path(input("File path: ").strip().strip('"')).expanduser()
                if not candidate.is_file():
                    print("File not found.")
                    continue
                path, findings = candidate, None

            elif choice == "2":
                value = input("Log format (OpenSSH or Apache Combined): ").strip().lower()
                if value == "openssh":
                    selected = "OpenSSH"
                elif value == "apache combined":
                    selected = "Apache Combined"
                else:
                    print("Unknown format. Type OpenSSH or Apache Combined.")
                    continue

                if selected != log_format:
                    log_format = selected
                    findings = None
                print(f"Selected format: {value}")

            elif choice == "3":
                if path is None or log_format is None:
                    print("Select a file and format first.")
                    continue

                # Clear the last run before attempting a new analysis.
                findings = None
                warnings = []
                skipped_records = 0

                result = analyze(path, log_format)

                if isinstance(result, dict):
                    # The real backend returns findings and analysis metadata.
                    findings = result["findings"]
                    warnings = result["warnings"]
                    skipped_records = result["skipped_records"]
                else:
                    # The existing demo and list-based test functions return a list.
                    findings = result

                if analyze is demo_analyze:
                    print(f"{len(findings)} findings. Synthetic examples only; no detection performed.")
                else:
                    print(f"{len(findings)} findings. Analysis complete.")

                if warnings:
                    print(f"Skipped records: {skipped_records}.")
                    first = warnings[0]
                    print(f'First warning on line {first["line_number"]}: {first["message"]}')

            elif choice == "4":
                if findings is None:
                    print("Run analysis first.")
                    continue
                if not findings:
                    print("No findings returned.")
                    continue

                for i, f in enumerate(findings, 1):
                    print(f'{i}. [{f["severity"]}] {f["title"]}')

                value = input("Finding number (Enter to return): ").strip()
                if value:
                    if not value.isdecimal() or not 1 <= int(value) <= len(findings):
                        print("Invalid finding number.")
                        continue

                    # The backend finding includes its stable ID and evidence lines.
                    print(json.dumps(findings[int(value) - 1], indent=2))

            elif choice == "5":
                if findings is None:
                    print("Run analysis first.")
                    continue

                dest = Path(
                    input("Output path (.txt or .json): ").strip().strip('"')
                ).expanduser()

                if dest.suffix.lower() not in (".txt", ".json"):
                    print("Unsupported extension.")
                    continue

                mode = (
                    "synthetic demonstration"
                    if analyze is demo_analyze
                    else "backend analysis"
                )
                report = {
                    "mode": mode,
                    "source": path.name,
                    "format": log_format,
                    "findings": findings,
                    "warnings": warnings,
                    "skipped_records": skipped_records,
                }

                if dest.suffix.lower() == ".json":
                    content = json.dumps(report, indent=2)
                else:
                    lines = [
                        f"Mode: {mode}",
                        f"Source: {path.name}",
                        f"Format: {log_format}",
                        f"Findings: {len(findings)}",
                        f"Skipped records: {skipped_records}",
                    ]

                    for i, f in enumerate(findings, 1):
                        detail = f.get("explanation") or f.get("detail", "")
                        lines.append(f'{i}. [{f["severity"]}] {f["title"]}')
                        lines.append(f"   {detail}")

                    for warning in warnings:
                        lines.append(
                            f'Warning on line {warning["line_number"]}: '
                            f'{warning["message"]}'
                        )
                    content = "\n".join(lines)

                # Preserve the original behavior: never overwrite an existing file.
                with dest.open("x", encoding="utf-8") as output:
                    output.write(content + "\n")

                print(f"Report saved: {dest}")

            elif choice == "6":
                return

            else:
                print("Invalid choice.")

        except (OSError, UnicodeError, ValueError) as exc:
            print(f"Unable to complete operation: {exc}")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nExiting.")