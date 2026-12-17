

package com.securityanalysis;

// import com.fasterxml.jackson.databind.JsonNode;
// import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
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

}
}


class AnalysisUtility {
    private  Map<String, Object> riskMatrix;
    private List<Map<String, Object>> dataList;

    
    public AnalysisUtility() {
        // Constructor
        System.out.println("Analyzer initialized.");
        this.riskMatrix = new HashMap<>();
        this.dataList = null; // Initialize dataList to null, set it when reading file
        this.riskMatrix.put("LOW", 1);
        this.riskMatrix.put("MEDIUM", 3);   
        this.riskMatrix.put("HIGH", 7);   
        this.riskMatrix.put("CRITICAL", 10);   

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
        } 
    }

    public void analyze_data() {
        // Analyze the loaded data
    }

    public void print_report() {
        // Print the analysis report
    }

}

