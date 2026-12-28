package test;

import analyzer.PhishAnalyzer;
import model.AnalysisResult;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Reports simple threshold metrics for the small, synthetic portfolio corpus. */
public final class EvaluationSuite {
    private static final int ALERT_THRESHOLD = 65;

    private EvaluationSuite() {}

    public static void run(String labelsFile) {
        try {
            Path labelsPath = Path.of(labelsFile);
            Path projectDir = Path.of(System.getProperty("user.dir"));
            List<String> rows = Files.readAllLines(labelsPath, StandardCharsets.UTF_8);
            int tp = 0, fp = 0, tn = 0, fn = 0;
            int evaluated = 0;

            for (int i = 1; i < rows.size(); i++) {
                String row = rows.get(i).trim();
                if (row.isEmpty() || row.startsWith("#")) continue;
                String[] fields = row.split(",", -1);
                if (fields.length != 2 || !(fields[1].equals("phishing") || fields[1].equals("benign"))) {
                    throw new IllegalArgumentException("Invalid label row " + (i + 1) + ": " + row);
                }

                Path emailPath = projectDir.resolve("samples").resolve(fields[0]).normalize();
                if (!emailPath.startsWith(projectDir.resolve("samples").normalize()) || !Files.isRegularFile(emailPath)) {
                    throw new IllegalArgumentException("Sample file not found or outside samples/: " + fields[0]);
                }
                String rawEmail = Files.readString(emailPath, StandardCharsets.UTF_8);
                AnalysisResult result = PhishAnalyzer.analyzeEmail(rawEmail);
                boolean actualPositive = fields[1].equals("phishing");
                boolean predictedPositive = result.getOverallScore() >= ALERT_THRESHOLD;
                if (actualPositive && predictedPositive) tp++;
                else if (!actualPositive && predictedPositive) fp++;
                else if (!actualPositive) tn++;
                else fn++;
                evaluated++;
                System.out.printf("%-48s label=%-8s score=%3d predicted=%s%n",
                    fields[0], fields[1], result.getOverallScore(), predictedPositive ? "review" : "below threshold");
            }

            if (evaluated == 0) throw new IllegalArgumentException("No labeled samples found in " + labelsFile);
            double precision = ratio(tp, tp + fp);
            double recall = ratio(tp, tp + fn);
            double f1 = precision + recall == 0 ? 0 : 2 * precision * recall / (precision + recall);
            System.out.printf("%nThreshold: %d/100 | Samples: %d%n", ALERT_THRESHOLD, evaluated);
            System.out.printf("TP=%d  FP=%d  TN=%d  FN=%d%n", tp, fp, tn, fn);
            System.out.printf("Precision=%.3f  Recall=%.3f  F1=%.3f%n", precision, recall, f1);
            System.out.println("Exploratory synthetic-corpus metrics only; this small set is not representative of production email.");
        } catch (Exception e) {
            System.err.println("Evaluation failed: " + e.getMessage());
            System.exit(1);
        }
    }

    private static double ratio(int numerator, int denominator) {
        return denominator == 0 ? 0 : (double) numerator / denominator;
    }
}
