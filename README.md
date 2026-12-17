# CrossLanguageDataAnalysis
This repo is to demonstrate the same data analysis of the same json file containing 15k security entries accross several programming languages. 

The purpose of this repository is to contrast and compare different approaches to the same analysis.



## R Analyzer


#### Sample Output: 
``` 
============================================================
             SECURITY JSON DATASET ANALYSIS REPORT          
============================================================
Source File:            ./Data/security_events_15k.json 
Total Records Parsed:   15000 
Date Range (UTC):       2026-11-01 00:00:27 to 2026-11-30 23:54:30 
Total Blocked Events:   1133 
Flagged High-Risk Users: 207 out of 250 

--- 1. Summary Metrics by Event Type ---
           event_type total_events risk_score bytes_transferred latency_ms
 PRIVILEGE_ESCALATION          180      15.62           5106.30     227.28
            PORT_SCAN          436      15.11           4365.54     224.91
         FAILED_LOGIN         2972       6.89           4368.74     225.82
             API_CALL         1296       4.37           4460.54     230.92
        LOGIN_SUCCESS         8277       4.30           4468.76     227.86
          FILE_ACCESS         1839       4.26           4556.65     227.86

--- 2. High & Critical Incidents by Department ---
  department severity incident_count
 Engineering     HIGH            150
 Engineering CRITICAL             74
     Finance     HIGH            118
     Finance CRITICAL             68
          HR     HIGH            135
          HR CRITICAL             51
  Operations     HIGH            150
  Operations CRITICAL             59
       Sales     HIGH            151
       Sales CRITICAL             72
    Security     HIGH            131
    Security CRITICAL             67

--- 3. Top 5 Highest-Risk UNBLOCKED Incidents (Anonymized) ---
 event_id           timestamp department         region           event_type
       89 2026-11-12 09:31:37      Sales      us-east-1         FAILED_LOGIN
     4950 2026-11-22 01:16:39   Security      us-west-2            PORT_SCAN
    12562 2026-11-22 06:50:03 Operations   eu-central-1 PRIVILEGE_ESCALATION
     2338 2026-11-15 16:16:44      Sales ap-northeast-1         FAILED_LOGIN
    14865 2026-11-03 11:46:51 Operations ap-northeast-1         FAILED_LOGIN
 severity risk_score
     HIGH      29.15
     HIGH      27.97
     HIGH      27.53
     HIGH      25.72
     HIGH      25.38
                                                      hashed_user
 412e65bd1dd935fe1255c978db6aa6f760457b0765ac167a5d9421a5fc842f95
 2b1de957d92f96a717a4b768ff84aa986357aa59d3e827e4db71157140e410ec
 88a124d73786b9ec7ff89e2f1c549d45dec41e4363043269e95823187fd0cf14
 be95459f6d0db0286c612e460c924727473b4a48cbfdbcf2e12708cfb3ee45ec
 6e410ab48eae7b55ab7eabdcca3a15be05d17fc9fbc583863f6b76df3070a8ad
============================================================
             SECURITY JSON DATASET ANALYSIS REPORT          
============================================================
Source File:            ./Data/security_events_15k.json 
Total Records Parsed:   15000 
Date Range (UTC):       2026-11-01 00:00:27 to 2026-11-30 23:54:30 
Total Blocked Events:   1133 
Flagged High-Risk Users: 207 out of 250 

--- 1. Summary Metrics by Event Type ---
           event_type total_events risk_score bytes_transferred latency_ms
 PRIVILEGE_ESCALATION          180      15.62           5106.30     227.28
            PORT_SCAN          436      15.11           4365.54     224.91
         FAILED_LOGIN         2972       6.89           4368.74     225.82
             API_CALL         1296       4.37           4460.54     230.92
        LOGIN_SUCCESS         8277       4.30           4468.76     227.86
          FILE_ACCESS         1839       4.26           4556.65     227.86

--- 2. High & Critical Incidents by Department ---
  department severity incident_count
 Engineering     HIGH            150
 Engineering CRITICAL             74
     Finance     HIGH            118
     Finance CRITICAL             68
          HR     HIGH            135
          HR CRITICAL             51
  Operations     HIGH            150
  Operations CRITICAL             59
       Sales     HIGH            151
       Sales CRITICAL             72
    Security     HIGH            131
    Security CRITICAL             67

--- 3. Top 5 Highest-Risk UNBLOCKED Incidents (Anonymized) ---
 event_id           timestamp department         region           event_type
       89 2026-11-12 09:31:37      Sales      us-east-1         FAILED_LOGIN
     4950 2026-11-22 01:16:39   Security      us-west-2            PORT_SCAN
    12562 2026-11-22 06:50:03 Operations   eu-central-1 PRIVILEGE_ESCALATION
     2338 2026-11-15 16:16:44      Sales ap-northeast-1         FAILED_LOGIN
    14865 2026-11-03 11:46:51 Operations ap-northeast-1         FAILED_LOGIN
 severity risk_score
     HIGH      29.15
     HIGH      27.97
     HIGH      27.53
     HIGH      25.72
     HIGH      25.38
                                                      hashed_user
 412e65bd1dd935fe1255c978db6aa6f760457b0765ac167a5d9421a5fc842f95
 2b1de957d92f96a717a4b768ff84aa986357aa59d3e827e4db71157140e410ec
 88a124d73786b9ec7ff89e2f1c549d45dec41e4363043269e95823187fd0cf14
 be95459f6d0db0286c612e460c924727473b4a48cbfdbcf2e12708cfb3ee45ec
 6e410ab48eae7b55ab7eabdcca3a15be05d17fc9fbc583863f6b76df3070a8ad
 ```


 ## Python Analyzer


 #### Sample Output:

 ============================================================
             SECURITY JSON DATASET ANALYSIS REPORT          
============================================================
Source File:            Data\security_events_15k.json
Total Records Parsed:   15000
Date Range (UTC):       2026-11-01 00:00:27 to 2026-11-30 23:54:30
Total Blocked Events:   1133
Flagged High-Risk Users:207 out of 250

--- 1. Summary Metrics by Event Type ---
          event_type  total_events  risk_score  bytes_transferred  latency_ms
PRIVILEGE_ESCALATION           180       15.62            5106.30      227.28
           PORT_SCAN           436       15.11            4365.54      224.91
        FAILED_LOGIN          2972        6.89            4368.74      225.82
            API_CALL          1296        4.37            4460.54      230.92
       LOGIN_SUCCESS          8277        4.30            4468.76      227.86
         FILE_ACCESS          1839        4.26            4556.65      227.86

--- 2. High & Critical Incidents by Department ---
 department severity  incident_count
Engineering     HIGH             150
Engineering CRITICAL              74
    Finance     HIGH             118
    Finance CRITICAL              68
         HR     HIGH             135
         HR CRITICAL              51
 Operations     HIGH             150
 Operations CRITICAL              59
      Sales     HIGH             151
      Sales CRITICAL              72
   Security     HIGH             131
   Security CRITICAL              67

--- 3. Top 5 Highest-Risk UNBLOCKED Incidents (Anonymized) ---
 event_id                 timestamp department         region           event_type severity  risk_score                                                      hashed_user
       89 2026-11-12 09:31:37+00:00      Sales      us-east-1         FAILED_LOGIN     HIGH       29.15 412e65bd1dd935fe1255c978db6aa6f760457b0765ac167a5d9421a5fc842f95
     4950 2026-11-22 01:16:39+00:00   Security      us-west-2            PORT_SCAN     HIGH       27.97 2b1de957d92f96a717a4b768ff84aa986357aa59d3e827e4db71157140e410ec
    12562 2026-11-22 06:50:03+00:00 Operations   eu-central-1 PRIVILEGE_ESCALATION     HIGH       27.53 88a124d73786b9ec7ff89e2f1c549d45dec41e4363043269e95823187fd0cf14
     2338 2026-11-15 16:16:44+00:00      Sales ap-northeast-1         FAILED_LOGIN     HIGH       25.72 be95459f6d0db0286c612e460c924727473b4a48cbfdbcf2e12708cfb3ee45ec
    14865 2026-11-03 11:46:51+00:00 Operations ap-northeast-1         FAILED_LOGIN     HIGH       25.38 6e410ab48eae7b55ab7eabdcca3a15be05d17fc9fbc583863f6b76df3070a8ad


## Java Analyzer 

** Maven was used as the builder ** 