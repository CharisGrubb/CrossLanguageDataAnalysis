
# Install required packages if not already installed:
r.install("jsonlite")
r.install("digest")

library(jsonlite)
library(digest)



# Labels for levels and thresholds for risk scoring
severity_levels <- c("LOW", "MEDIUM", "HIGH", "CRITICAL")
threshold_matrix <- array(c(5, 10, 15, 25, 1000, 5000, 15000, 50000), dim = c(4, 2))

# Multiplyer for the risk scoring formula
risk_weights <- c("LOW" = 1, "MEDIUM" = 3, "HIGH" = 7, "CRITICAL" = 10)

#Threshold for the number of alerts on a specific action - too many is red flags!
alert_thresholds <- new.env(hash = TRUE)
alert_thresholds[["FAILED_LOGIN"]] <- 5
alert_thresholds[["PORT_SCAN"]] <- 1
alert_thresholds[["PRIVILEGE_ESCALATION"]] <- 1


audit_config <- list(
  input_file = "./Data/security_events_15k.json",
  scanner_version = 2.0,
  monitored_severities = severity_levels,
  weights = risk_weights
)



# Validate file existence before parsing
if (!file.exists(audit_config$input_file)) {
  stop(paste("File not found:", audit_config$input_file, 
             "- Ensure the JSON file is in your working directory (getwd())."))
}

# Parse the 15,000-record JSON array directly into an R data frame
security_logs <- fromJSON(audit_config$input_file, flatten = TRUE)

# Convert timestamp strings to POSIXct date-time objects for time-based evaluation
security_logs$timestamp <- as.POSIXct(security_logs$timestamp, format = "%Y-%m-%dT%H:%M:%SZ", tz = "UTC")



# Expression: Vectorized risk score combining severity weight, bytes transferred, and latency
security_logs$risk_score <- round(
  risk_weights[security_logs$severity] * (1 + (security_logs$bytes_transferred / 10000)) + 
  (security_logs$latency_ms / 100), 
  2
)

flagged_users <- c()
unique_users <- unique(security_logs$user_id)

for (u in unique_users) {
  user_events <- security_logs[security_logs$user_id == u, ]
  failed_count <- sum(user_events$event_type == "FAILED_LOGIN")
  
  # Decision logic (if / else if / else)
  if (any(user_events$event_type == "PRIVILEGE_ESCALATION") && !all(user_events$is_blocked)) {
    flagged_users <- c(flagged_users, u)
  } else if (failed_count >= alert_thresholds[["FAILED_LOGIN"]] && max(user_events$risk_score) > 15) {
    flagged_users <- c(flagged_users, u)
  }
}



# Retrieve optional salt from environment variables (fallback for local testing)
hash_salt <- Sys.getenv("AUDIT_HASH_SALT", unset = "default_local_salt")

# Cryptographically hash PII fields (user_id and source_ip) using SHA-256
security_logs$hashed_user <- sapply(security_logs$user_id, function(x) {
  digest(paste0(hash_salt, x), algo = "sha256", serialize = FALSE)
})

security_logs$hashed_ip <- sapply(security_logs$source_ip, function(x) {
  digest(paste0(hash_salt, x), algo = "sha256", serialize = FALSE)
})

# Remove raw PII columns before generating reports or exporting
sanitized_logs <- subset(security_logs, select = -c(user_id, source_ip))

# ==============================================================================
# IN300-5: Report specific analysis of large datasets
# ==============================================================================

cat("============================================================\n")
cat("             SECURITY JSON DATASET ANALYSIS REPORT          \n")
cat("============================================================\n")
cat("Source File:           ", audit_config$input_file, "\n")
cat("Total Records Parsed:  ", nrow(sanitized_logs), "\n")
cat("Date Range (UTC):      ", format(min(sanitized_logs$timestamp)), "to", format(max(sanitized_logs$timestamp)), "\n")
cat("Total Blocked Events:  ", sum(sanitized_logs$is_blocked), "\n")
cat("Flagged High-Risk Users:", length(flagged_users), "out of", length(unique_users), "\n\n")

# 1. Breakdown by Event Type (Count, Mean Risk Score, Mean Bytes)
event_summary <- aggregate(
  cbind(risk_score, bytes_transferred, latency_ms) ~ event_type,
  data = sanitized_logs,
  FUN = function(x) round(mean(x), 2)
)
event_counts <- as.data.frame(table(sanitized_logs$event_type))
colnames(event_counts) <- c("event_type", "total_events")
event_report <- merge(event_counts, event_summary, by = "event_type")

cat("--- 1. Summary Metrics by Event Type ---\n")
print(event_report[order(-event_report$risk_score), ], row.names = FALSE)

#  Breakdown by Department and Severity
dept_critical <- subset(sanitized_logs, severity %in% c("HIGH", "CRITICAL"))
dept_summary <- aggregate(
  event_id ~ department + severity,
  data = dept_critical,
  FUN = length
)
colnames(dept_summary)[3] <- "incident_count"

cat("\n--- 2. High & Critical Incidents by Department ---\n")
print(dept_summary[order(dept_summary$department, -dept_summary$incident_count), ], row.names = FALSE)


unblocked_incidents <- subset(sanitized_logs, is_blocked == FALSE)
top_unblocked <- unblocked_incidents[order(-unblocked_incidents$risk_score), ][1:5, ]

cat("\n--- 3. Top 5 Highest-Risk UNBLOCKED Incidents (Anonymized) ---\n")
print(top_unblocked[, c("event_id", "timestamp", "department", "region", "event_type", "severity", "risk_score", "hashed_user")], row.names = FALSE)install.packages(c("jsonlite", "digest"))

library(jsonlite)
library(digest)


# Labels for levels and thresholds for risk scoring
severity_levels <- c("LOW", "MEDIUM", "HIGH", "CRITICAL")
threshold_matrix <- array(c(5, 10, 15, 25, 1000, 5000, 15000, 50000), dim = c(4, 2))

# Weights for the risk score multiplyer
risk_weights <- c("LOW" = 1, "MEDIUM" = 3, "HIGH" = 7, "CRITICAL" = 10)

alert_thresholds <- new.env(hash = TRUE)
alert_thresholds[["FAILED_LOGIN"]] <- 5
alert_thresholds[["PORT_SCAN"]] <- 1
alert_thresholds[["PRIVILEGE_ESCALATION"]] <- 1

# 3. Lists (heterogeneous collection for configuration and metadata)
audit_config <- list(
  input_file = "./Data/security_events_15k.json",
  scanner_version = 2.0,
  monitored_severities = severity_levels,
  weights = risk_weights
)



# Validate file existence before parsing
if (!file.exists(audit_config$input_file)) {
  stop(paste("File not found:", audit_config$input_file, 
             "- Ensure the JSON file is in your working directory (getwd())."))
}

# Parse the 15,000-record JSON array directly into an R data frame
security_logs <- fromJSON(audit_config$input_file, flatten = TRUE)

# Convert timestamp strings to POSIXct date-time objects for time-based evaluation
security_logs$timestamp <- as.POSIXct(security_logs$timestamp, format = "%Y-%m-%dT%H:%M:%SZ", tz = "UTC")



# Expression: Vectorized risk score combining severity weight, bytes transferred, and latency
security_logs$risk_score <- round(
  risk_weights[security_logs$severity] * (1 + (security_logs$bytes_transferred / 10000)) + 
  (security_logs$latency_ms / 100), 
  2
)

# Iteration & Decision: Evaluate user behavior across unique users in the dataset
flagged_users <- c()
unique_users <- unique(security_logs$user_id)

for (u in unique_users) {
  user_events <- security_logs[security_logs$user_id == u, ]
  failed_count <- sum(user_events$event_type == "FAILED_LOGIN")
  
  # Decision logic (if / else if / else)
  if (any(user_events$event_type == "PRIVILEGE_ESCALATION") && !all(user_events$is_blocked)) {
    flagged_users <- c(flagged_users, u)
  } else if (failed_count >= alert_thresholds[["FAILED_LOGIN"]] && max(user_events$risk_score) > 15) {
    flagged_users <- c(flagged_users, u)
  }
}



# Retrieve optional salt from environment variables (fallback for local testing)
hash_salt <- Sys.getenv("AUDIT_HASH_SALT", unset = "default_local_salt")

# Cryptographically hash PII fields (user_id and source_ip) using SHA-256
security_logs$hashed_user <- sapply(security_logs$user_id, function(x) {
  digest(paste0(hash_salt, x), algo = "sha256", serialize = FALSE)
})

security_logs$hashed_ip <- sapply(security_logs$source_ip, function(x) {
  digest(paste0(hash_salt, x), algo = "sha256", serialize = FALSE)
})

# Remove raw PII columns before generating reports or exporting
sanitized_logs <- subset(security_logs, select = -c(user_id, source_ip))



cat("============================================================\n")
cat("             SECURITY JSON DATASET ANALYSIS REPORT          \n")
cat("============================================================\n")
cat("Source File:           ", audit_config$input_file, "\n")
cat("Total Records Parsed:  ", nrow(sanitized_logs), "\n")
cat("Date Range (UTC):      ", format(min(sanitized_logs$timestamp)), "to", format(max(sanitized_logs$timestamp)), "\n")
cat("Total Blocked Events:  ", sum(sanitized_logs$is_blocked), "\n")
cat("Flagged High-Risk Users:", length(flagged_users), "out of", length(unique_users), "\n\n")

# 1. Breakdown by Event Type (Count, Mean Risk Score, Mean Bytes)
event_summary <- aggregate(
  cbind(risk_score, bytes_transferred, latency_ms) ~ event_type,
  data = sanitized_logs,
  FUN = function(x) round(mean(x), 2)
)
event_counts <- as.data.frame(table(sanitized_logs$event_type))
colnames(event_counts) <- c("event_type", "total_events")
event_report <- merge(event_counts, event_summary, by = "event_type")

cat("--- 1. Summary Metrics by Event Type ---\n")
print(event_report[order(-event_report$risk_score), ], row.names = FALSE)

# 2. Breakdown by Department and Severity
dept_critical <- subset(sanitized_logs, severity %in% c("HIGH", "CRITICAL"))
dept_summary <- aggregate(
  event_id ~ department + severity,
  data = dept_critical,
  FUN = length
)
colnames(dept_summary)[3] <- "incident_count"

cat("\n--- 2. High & Critical Incidents by Department ---\n")
print(dept_summary[order(dept_summary$department, -dept_summary$incident_count), ], row.names = FALSE)

# 3. Top 5 Highest-Risk Unblocked Incidents (Anonymized)
unblocked_incidents <- subset(sanitized_logs, is_blocked == FALSE)
top_unblocked <- unblocked_incidents[order(-unblocked_incidents$risk_score), ][1:5, ]

cat("\n--- 3. Top 5 Highest-Risk UNBLOCKED Incidents (Anonymized) ---\n")
print(top_unblocked[, c("event_id", "timestamp", "department", "region", "event_type", "severity", "risk_score", "hashed_user")], row.names = FALSE)