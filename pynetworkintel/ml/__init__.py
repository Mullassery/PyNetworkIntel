"""Deprecated alias for :mod:`pynetworkintel.baselines`.

``pynetworkintel.ml`` held stdlib-statistics baselines, not machine learning,
so it was renamed. Import from ``pynetworkintel.baselines`` instead; this
alias will be removed in 2.0. The old submodule paths
(``pynetworkintel.ml.anomaly`` etc.) resolve to the same module objects.
"""

import sys
import warnings

from pynetworkintel.baselines import (
    AnomalyDetector,
    BehavioralBaseline,
    PredictiveAnalyzer,
    anomaly,
    behavioral,
    predictive,
)

warnings.warn(
    "pynetworkintel.ml is deprecated; it is statistical baselining, not ML. "
    "Import from pynetworkintel.baselines instead (removed in 2.0).",
    DeprecationWarning,
    stacklevel=2,
)

for _mod in (anomaly, behavioral, predictive):
    sys.modules[f"{__name__}.{_mod.__name__.rsplit('.', 1)[1]}"] = _mod

__all__ = ["AnomalyDetector", "BehavioralBaseline", "PredictiveAnalyzer"]
