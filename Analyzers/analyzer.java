
// import com.fasterxml.jackson.databind.JsonNode;
// import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;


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
    }

    public void analyze_data() {
        // Analyze the loaded data
    }

    public void print_report() {
        // Print the analysis report
    }

}

