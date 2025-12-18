from __future__ import annotations

import pandas as pd
from sklearn.ensemble import IsolationForest


def compute_anomaly_scores(df: pd.DataFrame, n_estimators: int = 100) -> pd.DataFrame:
    df = df.sort_values("timestamp").copy()
    df["time_delta"] = df["timestamp"].diff().fillna(0)
    features = df[["length", "time_delta"]].values
    clf = IsolationForest(n_estimators=n_estimators, contamination='auto', random_state=42)
    clf.fit(features)
    scores = clf.score_samples(features)
    df["anomaly_score"] = scores
    return df
