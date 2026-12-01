"""Proposed result structure for completed analysis."""


def create_analysis_result(log_type):
    """Create a fresh result container for an analysis run.

    The analyzer should return this only after analysis completes.
    Creating a container does not mean a file has been analyzed.
    """
    return {
        "synthetic": False,
        "log_type": log_type,
        "findings": [],
        "warnings": [],
        "skipped_records": 0,
    }