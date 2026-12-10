
from pathlib import Path

import numpy as np
import pandas as pd
import hashlib,os

# thresholds for risk scoring
threshold_matrix = np.array(
    [
        [5, 1000],
        [10, 5000],
        [15, 15000],
        [25, 50000],
    ]
)

# Multiplier for the risk scoring formula by security level
risk_weights = {
    "LOW": 1,
    "MEDIUM": 3,
    "HIGH": 7,
    "CRITICAL": 10,
}

# Threshold for the number of alerts on a specific action
alert_thresholds = {
    "FAILED_LOGIN": 5,
    "PORT_SCAN": 1,
    "PRIVILEGE_ESCALATION": 1,
}

audit_config = {
    "input_file": Path("./Data/security_events_15k.json"),
    "scanner_version": 2.0,
    "monitored_severities": risk_weights.keys(),
    "weights": risk_weights,
}

# Validate file existence before parsing
input_path = audit_config["input_file"]
if not input_path.exists():
    raise FileNotFoundError(
        f"File not found: {input_path} - Ensure the JSON file is in your "
        f"working directory ({Path.cwd()})."
    )

# Parse the JSON array into a flattened pandas DataFrame
security_logs = pd.json_normalize(pd.read_json(input_path).to_dict(orient="records"))

# Convert timestamp strings to UTC datetime objects
security_logs["timestamp"] = pd.to_datetime(
    security_logs["timestamp"], format="%Y-%m-%dT%H:%M:%SZ", utc=True
)

# Ensure is_blocked is boolean (handles strings/ints if present in JSON)
if security_logs["is_blocked"].dtype == object:
    security_logs["is_blocked"] = (
        security_logs["is_blocked"]
        .astype(str)
        .str.lower()
        .map({"true": True, "false": False})
    )
security_logs["is_blocked"] = security_logs["is_blocked"].astype(bool)

# Vectorized risk score combining severity weight, bytes transferred, and latency
weights_series = security_logs["severity"].map(risk_weights)
security_logs["risk_score"] = (
    weights_series * (1 + (security_logs["bytes_transferred"] / 10000))
    + (security_logs["latency_ms"] / 100)
).round(2)

# Evaluate user behavior across unique users
flagged_users = []
unique_users = security_logs["user_id"].dropna().unique()

for u in unique_users:
    user_events = security_logs[security_logs["user_id"] == u]
    failed_count = (user_events["event_type"] == "FAILED_LOGIN").sum()
    has_priv_esc = (user_events["event_type"] == "PRIVILEGE_ESCALATION").any()
    all_blocked = bool(user_events["is_blocked"].all())
    max_risk = user_events["risk_score"].max()

    if has_priv_esc and not all_blocked:
        flagged_users.append(u)
    elif failed_count >= alert_thresholds["FAILED_LOGIN"] and max_risk > 15:
        flagged_users.append(u)

# Retrieve optional salt from environment variables (fallback for local testing)
hash_salt = os.getenv("AUDIT_HASH_SALT", "default_local_salt")


def sha256_salted(value: object, salt: str) -> str:
    if pd.isna(value):
        return ""
    return hashlib.sha256(f"{salt}{value}".encode("utf-8")).hexdigest()


# Cryptographically hash PII fields (user_id and source_ip) using SHA-256
security_logs["hashed_user"] = security_logs["user_id"].apply(
    lambda x: sha256_salted(x, hash_salt)
)
security_logs["hashed_ip"] = security_logs["source_ip"].apply(
    lambda x: sha256_salted(x, hash_salt)
)

# Remove raw PII columns before generating reports or exporting
sanitized_logs = security_logs.drop(columns=["user_id", "source_ip"])

print("=" * 60)
print("             SECURITY JSON DATASET ANALYSIS REPORT          ")
print("=" * 60)
print(f"Source File:            {input_path}")
print(f"Total Records Parsed:   {len(sanitized_logs)}")
min_ts = sanitized_logs["timestamp"].min().strftime("%Y-%m-%d %H:%M:%S")
max_ts = sanitized_logs["timestamp"].max().strftime("%Y-%m-%d %H:%M:%S")
print(f"Date Range (UTC):       {min_ts} to {max_ts}")
print(f"Total Blocked Events:   {int(sanitized_logs['is_blocked'].sum())}")
print(f"Flagged High-Risk Users:{len(flagged_users)} out of {len(unique_users)}\n")

# 1. Breakdown by Event Type (Count, Mean Risk Score, Mean Bytes, Mean Latency)
event_report = (
    sanitized_logs.groupby("event_type", as_index=False)
    .agg(
        total_events=("event_type", "count"),
        risk_score=("risk_score", "mean"),
        bytes_transferred=("bytes_transferred", "mean"),
        latency_ms=("latency_ms", "mean"),
    )
    .assign(
        risk_score=lambda df: df["risk_score"].round(2),
        bytes_transferred=lambda df: df["bytes_transferred"].round(2),
        latency_ms=lambda df: df["latency_ms"].round(2),
    )
    .sort_values(by="risk_score", ascending=False)
)

print("--- 1. Summary Metrics by Event Type ---")
print(event_report.to_string(index=False))

# 2. Breakdown by Department and Severity (HIGH and CRITICAL)
dept_critical = sanitized_logs[sanitized_logs["severity"].isin(["HIGH", "CRITICAL"])]
dept_summary = (
    dept_critical.groupby(["department", "severity"], as_index=False)
    .agg(incident_count=("event_id", "count"))
    .sort_values(by=["department", "incident_count"], ascending=[True, False])
)

print("\n--- 2. High & Critical Incidents by Department ---")
print(dept_summary.to_string(index=False))

# 3. Top 5 Highest-Risk Unblocked Incidents (Anonymized)
unblocked_incidents = sanitized_logs[~sanitized_logs["is_blocked"]]
top_unblocked = unblocked_incidents.sort_values(
    by="risk_score", ascending=False
).head(5)

report_cols = [
    "event_id",
    "timestamp",
    "department",
    "region",
    "event_type",
    "severity",
    "risk_score",
    "hashed_user",
]
available_cols = [c for c in report_cols if c in top_unblocked.columns]

print("\n--- 3. Top 5 Highest-Risk UNBLOCKED Incidents (Anonymized) ---")
print(top_unblocked[available_cols].to_string(index=False))