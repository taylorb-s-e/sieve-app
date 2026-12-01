"""Settings for dates missing from traditional OpenSSH logs."""

from dataclasses import dataclass, field
from datetime import date


@dataclass(frozen=True)
class AnalysisSettings:
    # Traditional syslog gives the month and day but leaves out the year.
    # Use the current year as an assumption so the user gets no year prompt.
    # Tests and callers analyzing an archive can supply a known year.
    starting_year: int = field(default_factory=lambda: date.today().year)

    def __post_init__(self):
        # Python treats True and False as integers in numeric comparisons.
        # Checking the exact type prevents True from becoming the year 1.
        if (
            type(self.starting_year) is not int
            or not 1 <= self.starting_year <= 9999
        ):
            raise ValueError("Starting year must be an integer from 1 to 9999.")