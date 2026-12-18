import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowRight, Download, RefreshCw, ShieldAlert } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { FindingDraft, ScanJob } from "../lib/types";
import { Button, Card, Empty, KeyValue, Progress, SeverityBadge, Spinner, StatusPill } from "../components/ui";

export default function ScanDetail() {
  const { id = "" } = useParams();
  const [job, setJob] = useState<ScanJob | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    async function load() {
      try {
        const data = await api.get<ScanJob>(`/scans/${id}`);
        if (alive) setJob(data);
      } catch (err) {
        if (alive) setError(errorText(err));
      }
    }
    void load();
    const timer = setInterval(() => void load(), 3000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [id]);

  if (error) return <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm">{error}</div>;
  if (!job) return <Spinner label="جارٍ تحميل نتيجة المهمة…" />;

  const findings: FindingDraft[] = job.result?.findings ?? [];
  const ports = job.result?.ports ?? [];

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <Link to="/pentest" className="flex items-center gap-1 text-xs text-muted hover:text-cyan-300">
          <ArrowRight size={14} /> العودة إلى المهام
        </Link>
        <Button variant="ghost" size="sm" onClick={() => window.location.reload()}>
          <RefreshCw size={13} /> تحديث
        </Button>
      </div>

      <Card>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <h2 className="mono text-sm font-semibold text-slate-100">{job.id}</h2>
              <StatusPill status={job.status} />
              <span className="rounded border border-line px-1.5 py-0.5 text-[10px] text-muted">{job.engine}</span>
            </div>
            <p className="mt-1 text-xs text-muted">
              {job.module} · <span className="mono">{job.target}</span> · {new Date(job.created_at).toLocaleString("ar")}
            </p>
          </div>
          <div className="w-48">
            <Progress value={job.progress} tone={job.status === "failed" ? "danger" : job.status === "completed" ? "ok" : "accent"} />
            <div className="mt-1 text-left text-[11px] text-muted">{job.progress}%</div>
          </div>
        </div>

        {job.error && (
          <div className="mt-3 rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-200">{job.error}</div>
        )}

        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <h3 className="mb-2 text-[11px] uppercase tracking-wide text-muted">لقطة النطاق (Scope snapshot)</h3>
            <pre className="mono overflow-x-auto rounded-lg border border-line bg-black/40 p-2.5 text-[10px] leading-relaxed text-slate-300">
              {JSON.stringify(job.scope_snapshot, null, 2)}
            </pre>
          </div>
          <div>
            <h3 className="mb-2 text-[11px] uppercase tracking-wide text-muted">بيانات التشغيل</h3>
            <KeyValue
              rows={[
                ["النتائج", <span className="mono">{job.findings_count}</span>],
                ["البداية", job.started_at ? new Date(job.started_at).toLocaleString("ar") : "—"],
                ["النهاية", job.finished_at ? new Date(job.finished_at).toLocaleString("ar") : "—"],
                ["المعاملات", <span className="mono text-[10px]">{JSON.stringify(job.params)}</span>],
              ]}
            />
          </div>
        </div>
      </Card>

      {ports.length > 0 && (
        <Card title="المنافذ والخدمات" subtitle={`${ports.length} منفذ مفتوح`}>
          <table className="w-full text-right text-xs">
            <thead className="text-[11px] text-muted">
              <tr className="border-b border-line">
                <th className="px-2 py-2">المنفذ</th>
                <th className="px-2 py-2">البروتوكول</th>
                <th className="px-2 py-2">الخدمة</th>
                <th className="px-2 py-2">المنتج/الإصدار</th>
                <th className="px-2 py-2">البانر</th>
              </tr>
            </thead>
            <tbody>
              {ports.map((port) => (
                <tr key={`${port.port}-${port.protocol}`} className="border-b border-line/50">
                  <td className="px-2 py-1.5 mono text-cyan-300">{port.port}</td>
                  <td className="px-2 py-1.5">{port.protocol}</td>
                  <td className="px-2 py-1.5">{port.service}</td>
                  <td className="px-2 py-1.5 mono text-[11px]">{[port.product, port.version].filter(Boolean).join(" ") || "—"}</td>
                  <td className="max-w-[280px] truncate px-2 py-1.5 mono text-[10px] text-muted">{port.banner || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}

      <Card title="النتائج المكتشفة" subtitle={`${findings.length} نتيجة`} actions={<ShieldAlert size={15} className="text-rose-300" />}>
        {findings.length === 0 ? (
          <Empty title="لا توجد نتائج في هذه المهمة" hint="قد يكون الهدف سليماً أو أن الفحص لم يكتمل بعد." />
        ) : (
          <div className="space-y-2">
            {findings.map((finding, index) => (
              <div key={`${finding.title}-${index}`} className="rounded-lg border border-line bg-panel2/40 p-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="text-xs font-medium text-slate-100">
                    {index + 1}. {finding.title}
                  </div>
                  <SeverityBadge severity={finding.severity} score={finding.cvss_score} />
                </div>
                <div className="mt-1 text-[11px] text-muted">{finding.category}</div>
                {finding.description && <p className="mt-1.5 text-[11px] leading-relaxed text-slate-300">{finding.description}</p>}
                {finding.evidence && (
                  <pre className="mono mt-2 max-h-32 overflow-auto rounded border border-line bg-black/40 p-2 text-[10px] text-slate-400">
                    {finding.evidence}
                  </pre>
                )}
                {finding.recommendation && (
                  <p className="mt-1.5 text-[11px] text-emerald-300/80">التوصية: {finding.recommendation}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card title="النتيجة الخام (JSON)" subtitle="للتكامل مع أدوات أخرى">
        <details>
          <summary className="cursor-pointer text-xs text-cyan-300">
            <span className="inline-flex items-center gap-1">
              <Download size={12} /> عرض البيانات الكاملة
            </span>
          </summary>
          <pre className="mono mt-2 max-h-96 overflow-auto rounded-lg border border-line bg-black/50 p-3 text-[10px] text-slate-300">
            {JSON.stringify(job.result, null, 2)}
          </pre>
        </details>
      </Card>
    </div>
  );
}
