"""Public entry point for analyzing a log file."""

# Both interfaces can import analyze_log from backend. They don't need
# to know which internal file coordinates the parsers and rules.
from .analyzer import analyze_log