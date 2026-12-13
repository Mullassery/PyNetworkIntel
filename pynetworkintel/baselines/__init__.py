"""Statistical baseline/anomaly/trend analysis over scan history.

This is stdlib ``statistics`` (z-scores, ratios, rate-of-change), not a
trained model. It was published as ``pynetworkintel.ml`` until 1.10; that
name still imports, with a ``DeprecationWarning``, but suggested machine
learning that was never there. Tests: tests/test_baselines.py.
"""

from .anomaly import AnomalyDetector
from .behavioral import BehavioralBaseline
from .predictive import PredictiveAnalyzer

__all__ = [
    "AnomalyDetector",
    "BehavioralBaseline",
    "PredictiveAnalyzer",
]
