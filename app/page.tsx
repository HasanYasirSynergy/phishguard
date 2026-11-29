"use client";

import { useState } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  Loader2,
  Radar,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Sparkles,
} from "lucide-react";
import { SAMPLES } from "@/lib/samples";
import { buildReport, reportFilename } from "@/lib/report";
import type { AnalyzeResponse, Verdict } from "@/lib/types";

const VERDICT_STYLE: Record<
  Verdict,
  { badge: string; bar: string; Icon: typeof ShieldCheck }
> = {
  Safe: {
    badge: "bg-emerald-500/10 text-emerald-400 border-emerald-500/30",
    bar: "bg-emerald-500",
    Icon: ShieldCheck,
  },
  Suspicious: {
    badge: "bg-amber-500/10 text-amber-400 border-amber-500/30",
    bar: "bg-amber-500",
    Icon: ShieldQuestion,
  },
  "High-Risk Phishing": {
    badge: "bg-rose-500/10 text-rose-400 border-rose-500/30",
    bar: "bg-rose-500",
    Icon: ShieldAlert,
  },
};

const SAMPLE_STYLE = {
  emerald: "hover:border-emerald-500/50 hover:text-emerald-400",
  amber: "hover:border-amber-500/50 hover:text-amber-400",
  rose: "hover:border-rose-500/50 hover:text-rose-400",
} as const;

const SAMPLE_DOT = {
  emerald: "bg-emerald-500",
  amber: "bg-amber-500",
  rose: "bg-rose-500",
} as const;

export default function Home() {
  const [emailText, setEmailText] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [analyzedAt, setAnalyzedAt] = useState<Date | null>(null);
  const [copied, setCopied] = useState(false);

  async function analyze() {
    if (!emailText.trim() || loading) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ emailText }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok || !data) {
        throw new Error(data?.error ?? "Analysis failed. Please try again.");
      }
      setResult(data as AnalyzeResponse);
      setAnalyzedAt(new Date());
      setCopied(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setLoading(false);
    }
  }

  async function copyReport() {
    if (!result || !analyzedAt) return;
    const md = buildReport(result, analyzedAt);
    try {
      await navigator.clipboard.writeText(md);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = md;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  function downloadReport() {
    if (!result || !analyzedAt) return;
    const blob = new Blob([buildReport(result, analyzedAt)], {
      type: "text/markdown;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = reportFilename(analyzedAt);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  const style = result ? VERDICT_STYLE[result.verdict] : null;

  return (
    <div className="flex min-h-screen flex-col bg-background text-zinc-100 lg:h-screen">
      <header className="flex items-center justify-between border-b border-border-subtle px-6 py-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-border-subtle bg-card">
            <Radar className="h-4 w-4 text-zinc-200" />
          </div>
          <span className="text-sm font-semibold tracking-tight">PhishGuard</span>
          <span className="hidden text-sm text-zinc-500 sm:inline">
            Email threat triage
          </span>
        </div>
      </header>

      <main className="grid flex-1 grid-cols-1 lg:min-h-0 lg:grid-cols-2">
        {/* Left panel */}
        <section className="flex flex-col gap-4 border-b border-border-subtle p-6 lg:min-h-0 lg:border-b-0 lg:border-r">
          <div>
            <h2 className="text-sm font-medium text-zinc-200">Email source</h2>
            <p className="mt-1 text-sm text-zinc-500">
              Paste the raw email with headers, or load a sample.
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            {SAMPLES.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => {
                  setEmailText(s.text);
                  setError(null);
                }}
                className={`flex items-center gap-2 rounded-lg border border-border-subtle bg-card px-3 py-1.5 text-sm text-zinc-300 transition-colors ${SAMPLE_STYLE[s.tone]}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${SAMPLE_DOT[s.tone]}`} />
                {s.label}
              </button>
            ))}
          </div>

          <textarea
            value={emailText}
            onChange={(e) => setEmailText(e.target.value)}
            spellCheck={false}
            placeholder={"From: ...\nReply-To: ...\nSubject: ...\n\nPaste the full email here"}
            className="min-h-[320px] flex-1 resize-none rounded-xl border border-border-subtle bg-card p-4 font-mono text-[13px] leading-relaxed text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-600 focus:outline-none"
          />

          <button
            type="button"
            onClick={analyze}
            disabled={loading || !emailText.trim()}
            className="flex h-11 items-center justify-center gap-2 rounded-lg bg-zinc-100 text-sm font-medium text-zinc-900 transition-colors hover:bg-white disabled:cursor-not-allowed disabled:opacity-40"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Analyzing...
              </>
            ) : (
              <>
                <Sparkles className="h-4 w-4" />
                Analyze Email
              </>
            )}
          </button>
        </section>

        {/* Right panel */}
        <section className="flex flex-col lg:min-h-0">
          <div className="flex-1 overflow-y-auto p-6">
            {error && (
              <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                {error}
              </div>
            )}

            {!result && !loading && (
              <div className="flex h-full min-h-[300px] flex-col items-center justify-center text-center">
                <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-border-subtle bg-card">
                  <ShieldCheck className="h-5 w-5 text-zinc-500" />
                </div>
                <p className="mt-4 text-sm font-medium text-zinc-300">No analysis yet</p>
                <p className="mt-1 max-w-xs text-sm text-zinc-500">
                  Load a sample or paste an email, then run the analysis to see the verdict here.
                </p>
              </div>
            )}

            {loading && !result && (
              <div className="flex h-full min-h-[300px] flex-col items-center justify-center text-zinc-500">
                <Loader2 className="h-6 w-6 animate-spin" />
                <p className="mt-3 text-sm">Inspecting headers, links and language...</p>
              </div>
            )}

            {result && style && (
              <div className={`space-y-4 ${loading ? "opacity-50" : ""}`}>
                <div className="rounded-xl border border-border-subtle bg-card p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <span
                      className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-sm font-medium ${style.badge}`}
                    >
                      <style.Icon className="h-4 w-4" />
                      {result.verdict}
                    </span>
                    <span className="text-xs text-zinc-500">
                      {result.source === "gemini"
                        ? `Gemini (${result.model ?? "unknown model"})`
                        : "Heuristic engine (offline fallback)"}
                    </span>
                  </div>

                  <div className="mt-5">
                    <div className="flex items-baseline justify-between">
                      <span className="text-xs uppercase tracking-wider text-zinc-500">
                        Confidence
                      </span>
                      <span className="text-lg font-semibold tabular-nums">
                        {result.confidence}%
                      </span>
                    </div>
                    <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-zinc-800">
                      <div
                        className={`h-full rounded-full ${style.bar}`}
                        style={{ width: `${result.confidence}%` }}
                      />
                    </div>
                  </div>

                  <p className="mt-5 text-sm leading-relaxed text-zinc-300">
                    {result.summary}
                  </p>
                </div>

                <Card title="Red flags">
                  <ul className="space-y-2">
                    {result.redFlags.length === 0 ? (
                      <li className="text-sm text-zinc-500">None identified</li>
                    ) : (
                      result.redFlags.map((f, i) => (
                        <li key={i} className="flex gap-2.5 text-sm text-zinc-300">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                          <span>{f}</span>
                        </li>
                      ))
                    )}
                  </ul>
                </Card>

                <Card title="Suspicious indicators">
                  {result.indicators.length === 0 ? (
                    <p className="text-sm text-zinc-500">None extracted</p>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {result.indicators.map((ind, i) => (
                        <code
                          key={i}
                          className="break-all rounded-md border border-border-subtle bg-zinc-900 px-2 py-1 font-mono text-xs text-zinc-300"
                        >
                          {ind}
                        </code>
                      ))}
                    </div>
                  )}
                </Card>

                <Card title="Containment steps">
                  <ol className="space-y-2">
                    {result.containmentSteps.map((s, i) => (
                      <li key={i} className="flex gap-3 text-sm text-zinc-300">
                        <span className="mt-px flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-border-subtle text-[11px] text-zinc-400">
                          {i + 1}
                        </span>
                        <span>{s}</span>
                      </li>
                    ))}
                  </ol>
                </Card>
              </div>
            )}
          </div>

          {/* Export bar */}
          <div className="flex flex-wrap gap-3 border-t border-border-subtle bg-background p-4">
            <button
              type="button"
              onClick={copyReport}
              disabled={!result}
              className="flex h-10 flex-1 items-center justify-center gap-2 rounded-lg border border-border-subtle bg-card text-sm text-zinc-200 transition-colors hover:border-zinc-600 disabled:cursor-not-allowed disabled:opacity-40"
            >
              {copied ? (
                <>
                  <Check className="h-4 w-4 text-emerald-400" />
                  Copied!
                </>
              ) : (
                <>
                  <Copy className="h-4 w-4" />
                  Copy Incident Report
                </>
              )}
            </button>
            <button
              type="button"
              onClick={downloadReport}
              disabled={!result}
              className="flex h-10 flex-1 items-center justify-center gap-2 rounded-lg border border-border-subtle bg-card text-sm text-zinc-200 transition-colors hover:border-zinc-600 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Download className="h-4 w-4" />
              Download .md Report
            </button>
          </div>
        </section>
      </main>
    </div>
  );
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-border-subtle bg-card p-5">
      <h3 className="mb-3 text-xs font-medium uppercase tracking-wider text-zinc-500">
        {title}
      </h3>
      {children}
    </div>
  );
}
