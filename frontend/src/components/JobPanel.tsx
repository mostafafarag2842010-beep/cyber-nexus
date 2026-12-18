import { useEffect, useState } from "react";
import { api } from "../lib/api";
import type { ScanJob } from "../lib/types";
import { Empty, Progress, SeverityBadge, Spinner, StatusPill } from "./ui";

export function JobPanel({ jobId }: { jobId: string }) {
  const [job, setJob] = useState<ScanJob | null>(null);

  useEffect(() => {
    let alive = true;
    async function load() {
      try {
        const data = await api.get<ScanJob>(`/scans/${jobId}`);
        if (alive) setJob(data);
      } catch {
        /* transient */
      }
    }
    void load();
    const timer = setInterval(() => {
      if (job?.status === "completed" || job?.status === "failed") return;
      void load();
    }, 2500);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [jobId, job?.status]);

  if (!job) return <Spinner label="جارٍ تنفيذ الفحص…" />;

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <StatusPill status={job.status} />
          <span className="mono text-[10px] text-muted">{job.id.slice(0, 8)}</span>
          <span className="text-[11px] text-muted">{job.engine}</span>
        </div>
        <div className="w-40">
          <Progress value={job.progress} tone={job.status === "failed" ? "danger" : job.status === "completed" ? "ok" : "accent"} />
        </div>
      </div>

      {job.error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-200">{job.error}</div>
      )}

      {(job.result?.findings ?? []).length === 0 ? (
        <Empty title={job.status === "completed" ? "لا نتائج في هذا الفحص" : "لم تكتمل النتائج بعد"} />
      ) : (
        <div className="space-y-2">
          {(job.result.findings ?? []).map((finding, index) => (
            <div key={`${finding.title}-${index}`} className="rounded-lg border border-line bg-panel2/40 p-3">
              <div className="flex items-start justify-between gap-2">
                <span className="text-xs font-medium text-slate-100">{finding.title}</span>
                <SeverityBadge severity={finding.severity} score={finding.cvss_score} />
              </div>
              {finding.description && <p className="mt-1 text-[11px] leading-relaxed text-slate-300">{finding.description}</p>}
              {finding.evidence && (
                <pre className="mono mt-1.5 max-h-28 overflow-auto rounded border border-line bg-black/40 p-2 text-[10px] text-slate-400">
                  {finding.evidence}
                </pre>
              )}
              {finding.recommendation && <p className="mt-1 text-[11px] text-emerald-300/80">التوصية: {finding.recommendation}</p>}
            </div>
          ))}
        </div>
      )}

      {(job.result?.ports ?? []).length > 0 && (
        <pre className="mono max-h-48 overflow-auto rounded-lg border border-line bg-black/40 p-2.5 text-[10px] text-slate-300">
          {JSON.stringify(job.result.ports, null, 2)}
        </pre>
      )}
    </div>
  );
}
