export type Verdict = "Safe" | "Suspicious" | "High-Risk Phishing";

export interface AnalysisResult {
  verdict: Verdict;
  confidence: number;
  summary: string;
  redFlags: string[];
  indicators: string[];
  containmentSteps: string[];
}

export interface AnalyzeResponse extends AnalysisResult {
  source: "gemini" | "heuristic";
  /** Gemini model id, present only when source is "gemini". */
  model?: string;
}
