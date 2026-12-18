import { useCallback, useEffect, useState } from "react";
import { Filter, RefreshCw, ShieldAlert } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { Finding, Paged } from "../lib/types";
import { useProjects } from "../lib/hooks";
import { Button, Card, Empty, Modal, SeverityBadge, Spinner, StatusPill, Toast } from "../components/ui";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const STATUSES = ["open", "triaged", "in_progress", "fixed", "retest", "closed", "accepted_risk", "false_positive"];

export default function Findings() {
  const { projects } = useProjects();
  const [projectId, setProjectId] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [query, setQuery] = useState("");
  const [rows, setRows] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ size: "50" });
      if (projectId) params.set("project_id", projectId);
      if (severity) params.set("severity", severity);
      if (status) params.set("status", status);
      if (query.trim()) params.set("q", query.trim());
      const data = await api.get<Paged<Finding>>(`/findings?${params.toString()}`);
      setRows(data.items);
      setTotal(data.total);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLoading(false);
    }
  }, [projectId, severity, status, query]);

  useEffect(() => {
    void load();
  }, [load]);

  async function update(finding: Finding, patch: Record<string, unknown>) {
    try {
      const updated = await api.patch<Finding>(`/findings/${finding.id}`, patch);
      setSelected(updated);
      setToast({ msg: "تم تحديث حالة النتيجة", tone: "ok" });
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  async function retest(finding: Finding) {
    try {
      await api.post(`/findings/${finding.id}/retest`);
      setToast({ msg: "تم إرسال مهمة إعادة فحص", tone: "ok" });
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  return (
    <div className="space-y-4">
      <Card title="المرشّحات" actions={<Filter size={15} className="text-cyan-300" />}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <label>المشروع</label>
            <select className="w-full" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              <option value="">كل المشاريع</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
          <div>
            <label>الخطورة</label>
            <select className="w-full" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">الكل</option>
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
          <div>
            <label>الحالة</label>
            <select className="w-full" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">الكل</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </div>
          <div className="lg:col-span-2">
            <label>بحث</label>
            <div className="flex gap-2">
              <input className="w-full" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="عنوان / CVE / وصف" />
              <Button variant="ghost" onClick={() => void load()}>
                <RefreshCw size={14} />
              </Button>
            </div>
          </div>
        </div>
      </Card>

      <Card title={`النتائج (${total})`} subtitle="اضغط على أي نتيجة لعرض الأدلة وتحديث حالتها" actions={<ShieldAlert size={15} className="text-rose-300" />}>
        {loading ? (
          <Spinner />
        ) : rows.length === 0 ? (
          <Empty title="لا توجد نتائج مطابقة" hint="غيّر المرشّحات أو شغّل مهمة فحص جديدة." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-right text-xs">
              <thead className="text-[11px] text-muted">
                <tr className="border-b border-line">
                  <th className="px-2 py-2">الخطورة</th>
                  <th className="px-2 py-2">العنوان</th>
                  <th className="px-2 py-2">التصنيف</th>
                  <th className="px-2 py-2">CVE/CWE</th>
                  <th className="px-2 py-2">CVSS</th>
                  <th className="px-2 py-2">الحالة</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((finding) => (
                  <tr key={finding.id} className="table-row cursor-pointer border-b border-line/50" onClick={() => setSelected(finding)}>
                    <td className="px-2 py-2"><SeverityBadge severity={finding.severity} /></td>
                    <td className="max-w-[320px] truncate px-2 py-2 text-slate-200">{finding.title}</td>
                    <td className="px-2 py-2 text-muted">{finding.category}</td>
                    <td className="px-2 py-2 mono text-[10px] text-muted">{[finding.cve_id, finding.cwe_id].filter(Boolean).join(" / ") || "—"}</td>
                    <td className="px-2 py-2 mono">{finding.cvss_score ? finding.cvss_score.toFixed(1) : "—"}</td>
                    <td className="px-2 py-2"><StatusPill status={finding.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {selected && (
        <Modal title={selected.title} onClose={() => setSelected(null)} wide>
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={selected.severity} score={selected.cvss_score} />
              <StatusPill status={selected.status} />
              {selected.cve_id && <span className="rounded border border-line px-1.5 py-0.5 mono text-[10px]">{selected.cve_id}</span>}
              {selected.cwe_id && <span className="rounded border border-line px-1.5 py-0.5 mono text-[10px]">{selected.cwe_id}</span>}
            </div>

            {selected.description && <p className="leading-relaxed text-slate-300">{selected.description}</p>}

            {selected.evidence && (
              <div>
                <div className="mb-1 text-[11px] text-muted">الدليل التقني</div>
                <pre className="mono max-h-56 overflow-auto rounded-lg border border-line bg-black/50 p-2.5 text-[10px] text-slate-300">
                  {selected.evidence}
                </pre>
              </div>
            )}

            {selected.recommendation && (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-2.5 text-emerald-200/90">
                <span className="font-medium">التوصية: </span>
                {selected.recommendation}
              </div>
            )}

            <div className="flex flex-wrap items-end gap-2 border-t border-line pt-3">
              <div>
                <label>تحديث الحالة</label>
                <select
                  className="w-44"
                  defaultValue={selected.status}
                  onChange={(e) => void update(selected, { status: e.target.value })}
                >
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>
              <div>
                <label>المسؤول</label>
                <input
                  className="w-44"
                  defaultValue={selected.assignee}
                  placeholder="اسم المحلل"
                  onBlur={(e) => void update(selected, { assignee: e.target.value })}
                />
              </div>
              <Button variant="ghost" onClick={() => void retest(selected)}>
                إعادة فحص
              </Button>
            </div>
          </div>
        </Modal>
      )}

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
