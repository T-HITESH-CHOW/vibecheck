"use client";

import { useState } from "react";

import type { ReasoningResult } from "@/lib/api/client";
import { createApiClient } from "@/lib/api/client";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";

const SUGGESTIONS = [
  "What are the most important security issues in this project?",
  "Which findings share the same root cause?",
  "Which issues should be fixed first?",
  "Which remediation proposals are waiting for review?",
];

export function ProjectQuestionForm({
  workspaceId,
  projectId,
}: {
  workspaceId: string;
  projectId: string;
}) {
  const [question, setQuestion] = useState(SUGGESTIONS[0]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [answer, setAnswer] = useState<ReasoningResult | null>(null);

  async function ask(value?: string) {
    const text = (value ?? question).trim();
    if (text.length < 3) return;
    setPending(true);
    setError(null);
    setAnswer(null);
    const result = await createApiClient(getSupabaseBrowserClient()).askProject(
      workspaceId,
      projectId,
      text,
    );
    setPending(false);
    if (result.error) {
      setError(result.error.message);
      return;
    }
    setAnswer(result.data);
  }

  return (
    <div className="space-y-4">
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void ask();
        }}
        className="space-y-3"
      >
        <label className="block">
          <span className="mono-sm mb-2 block text-ash">Ask about this project</span>
          <textarea
            value={question}
            onChange={(event) => setQuestion(event.target.value)}
            rows={2}
            maxLength={500}
            className="w-full border border-hairline bg-void px-3 py-2 font-mono text-[12px] text-fog outline-none focus:border-lavender/60"
          />
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <button type="submit" disabled={pending} className="btn btn-primary h-9 px-3 disabled:opacity-60">
            {pending ? "Thinking…" : "Ask"}
          </button>
          {SUGGESTIONS.slice(1).map((item) => (
            <button
              key={item}
              type="button"
              onClick={() => {
                setQuestion(item);
                void ask(item);
              }}
              className="mono-sm border border-hairline px-2 py-1 text-ash hover:text-fog"
            >
              {item}
            </button>
          ))}
        </div>
      </form>

      {error ? (
        <p role="alert" className="border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-[11px] text-red-200">
          {error}
        </p>
      ) : null}

      {answer ? (
        <div className="border border-hairline bg-abyss p-4">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            {(answer.labels ?? []).map((label) => (
              <span
                key={label}
                className="border border-violet/30 bg-violet/10 px-2 py-0.5 font-mono text-[9px] uppercase tracking-[0.12em] text-lavender"
              >
                {label.replace(/_/g, " ")}
              </span>
            ))}
            <span className="font-mono text-[10px] text-ash">
              {answer.model ? `model ${answer.model}` : "deterministic"}
            </span>
          </div>
          <p className="whitespace-pre-wrap font-mono text-[12px] leading-relaxed text-muted">
            {answer.answer ?? answer.sections?.plain ?? "No answer was produced."}
          </p>
          {answer.highlights?.length ? (
            <ul className="mt-3 space-y-1">
              {answer.highlights.map((item) => (
                <li key={item} className="font-mono text-[11px] text-lavender">
                  · {item}
                </li>
              ))}
            </ul>
          ) : null}
          {answer.finding_refs?.length ? (
            <p className="mt-3 font-mono text-[10px] text-ash">
              Grounded in findings:{" "}
              {answer.finding_refs.map((id) => (
                <a key={id} href={`/app/findings/${id}`} className="mr-2 text-lavender hover:underline">
                  {id.slice(0, 8)}
                </a>
              ))}
            </p>
          ) : null}
          {answer.limitations?.length ? (
            <ul className="mt-3 space-y-1 border-t border-hairline pt-3">
              {answer.limitations.map((item) => (
                <li key={item} className="font-mono text-[10px] leading-relaxed text-ash">
                  limitation: {item}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
