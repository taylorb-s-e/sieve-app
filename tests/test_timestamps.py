import unittest
from datetime import timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from backend.settings import AnalysisSettings
from backend.timestamps import SyslogTimestampResolver


class TimestampTests(unittest.TestCase):
    def test_settings_validation(self):
        for year in (0, 10000, "2026", True):
            with self.subTest(year=year):
                with self.assertRaises(ValueError):
                    AnalysisSettings(year)

    def test_plain_timestamp(self):
        resolver = SyslogTimestampResolver(AnalysisSettings(2026))

        result = resolver.parse("Nov 16 10:15:03")

        self.assertEqual(
            result.isoformat(),
            "2026-11-16T10:15:03",
        )
        self.assertIsNone(result.tzinfo)

    def test_multiple_years(self):
        resolver = SyslogTimestampResolver(AnalysisSettings(2025))

        timestamps = [
            "Dec 31 23:59:50",
            "Jan  1 00:00:10",
            "Dec 31 23:59:55",
            "Jan  1 00:00:05",
        ]

        years = [resolver.parse(text).year for text in timestamps]

        self.assertEqual(years, [2025, 2026, 2026, 2027])

    def test_malformed_timestamp(self):
        resolver = SyslogTimestampResolver(AnalysisSettings(2026))

        for text in ("not a date", "Xxx 01 12:00:00", "Nov 16 25:00:00"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    resolver.parse(text)

    def test_backward_timestamp(self):
        resolver = SyslogTimestampResolver(AnalysisSettings(2026))
        resolver.parse("Nov 16 10:15:03")

        with self.assertRaisesRegex(ValueError, "backward"):
            resolver.parse("Nov 16 10:14:00")

        self.assertEqual(resolver.previous.minute, 15)

    def test_invalid_entry_does_not_advance_year(self):
        resolver = SyslogTimestampResolver(AnalysisSettings(2025))
        resolver.parse("Dec 31 23:59:50")

        with self.assertRaises(ValueError):
            resolver.parse("Jan 32 00:00:00")

        self.assertEqual(resolver.current_year, 2025)
        self.assertEqual(resolver.parse("Jan 01 00:00:00").year, 2026)


    def test_default_year(self):
        from datetime import date

        resolver = SyslogTimestampResolver()
        result = resolver.parse("Nov 17 10:15:03")

        self.assertEqual(result.year, date.today().year)

if __name__ == "__main__":
    unittest.main()