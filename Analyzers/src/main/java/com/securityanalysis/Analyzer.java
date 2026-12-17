

package com.securityanalysis;

// import com.fasterxml.jackson.databind.JsonNode;
// import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.io.File;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;



public class Analyzer{
// MAIN METHOD ---- STARTING POINT OF THE PROGRAM
public static void main(String[] args) {

    System.out.println("Starting the analyzer...");

    String filePath = "Data\\security_events_15k.json"; 

    AnalysisUtility myAnalyzer = new AnalysisUtility();
    myAnalyzer.load_file(filePath);
    myAnalyzer.analyze_data();

}
}


class AnalysisUtility {
    private  Map<String, Integer> riskMatrix;
    private Map<String, Integer> alertThresholds;
    private List<Map<String, Object>> dataList;

    
    public AnalysisUtility() {
        // Constructor
        System.out.println("Analyzer initialized.");
        this.riskMatrix = new HashMap<>();
        this.alertThresholds = new HashMap<>();

        this.dataList = null; // Initialize dataList to null, set it when reading file
      
        // Initialize risk matrix and alert thresholds.
        this.riskMatrix.put("LOW", 1);
        this.riskMatrix.put("MEDIUM", 3);   
        this.riskMatrix.put("HIGH", 7);   
        this.riskMatrix.put("CRITICAL", 10);   

        // One failed log in will not trigger an alert, but 5 or more failed logins will. One port scan or privilege escalation will trigger an alert.
        this.alertThresholds.put("FAILED_LOGIN", 5);
        this.alertThresholds.put("PORT_SCAN", 1);   
        this.alertThresholds.put("PRIVILEGE_ESCALATION", 1);   

    }

    public void load_file(String filePath) {
        // Load the file and process it
        try {
            ObjectMapper mapper = new ObjectMapper();
            this.dataList = mapper.readValue(new File(filePath), 
                        new TypeReference<List<Map<String, Object>>>() {});
            System.out.println("File loaded successfully. Number of records: " + this.dataList.size());

        } catch (IOException e) {
            System.err.println("Error reading file: " + e.getMessage());
            this.dataList = null; // Reset dataList to null in case of error and there's data already imported
        } 
    }

    public void analyze_data() {
        if (this.dataList == null) { //Ensure there is data loaded
            System.err.println("No data to analyze. Please load the file first.");
            return;
        }
        // Extract all unique users pairs into a List
        List<String> uniqueUser = this.dataList.stream()
            .map(map -> (String) map.get("user_id"))
            .filter(Objects::nonNull)
            .distinct()
            .toList(); 
        
        //Loop through each unique user and analyzer their behavior
        for (String user : uniqueUser) {
            // Filter the dataList for the current user
            List<Map<String, Object>> userEvents = this.dataList.stream()
                .filter(map -> user.equals(map.get("user_id")))
                .toList();

            // Analyze the user's events
            int totalRiskScore = 0;
            Map<String, Integer> eventCounts = new HashMap<>();

            for (Map<String, Object> event : userEvents) {
                String eventType = (String) event.get("event_type");
                if (eventType != null) {
                    // Count the occurrences of each event type
                    eventCounts.put(eventType, eventCounts.getOrDefault(eventType, 0) + 1);
                    // Calculate risk score based on the risk matrix
                    totalRiskScore += this.riskMatrix.getOrDefault(eventType.toUpperCase(), 0);
                }
            }

            // Check if any alert thresholds are exceeded
            boolean alertTriggered = false;
            for (Map.Entry<String, Integer> entry : this.alertThresholds.entrySet()) {
                String alertEventType = entry.getKey();
                int threshold = entry.getValue();
                int count = eventCounts.getOrDefault(alertEventType, 0);
                if (count >= threshold) {
                    alertTriggered = true;
                    System.out.println("Alert triggered for user " + user + ": " + alertEventType + " count: " + count);
                }
            }

            // Print the analysis result for the user
            System.out.println("User: " + user + ", Total Risk Score: " + totalRiskScore + ", Alert Triggered: " + alertTriggered);
        }
    }

    public void print_report() {
        // Print the analysis report
    }

}

