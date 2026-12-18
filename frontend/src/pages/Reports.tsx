import { useCallback, useEffect, useState } from "react";
import { Download, FileText, Sparkles } from "lucide-react";
import { api, downloadFile, errorText } from "../lib/api";
import type { Paged, ReportItem } from "../lib/types";
import { useProjects } from "../lib/hooks";
import { Button, Card, Empty, Field, SeverityBadge, Spinner, Toast } from "../components/ui";

interface GenerateResult {
  id: string;
  formats: string[];
  summary: { total: number; by_severity: Record<string, number>; risk_score: number };
  downloads: Record<string, string>;
}

export default function Reports() {
  const { projects } = useProjects();
  const [projectId, setProjectId] = useState("");
  const [title, setTitle] = useState("التقرير الأمني الدوري");
  const [type, setType] = useState("technical");
  const [formats, setFormats] = useState<string[]>(["pdf", "html", "csv", "json"]);
  const [result, setResult] = useState<GenerateResult | null>(null);
  const [rows, setRows] = useState<ReportItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  const load = useCallback(async () => {
    if (!projectId) return;
    try {
      const data = await api.get<{ items: ReportItem[] }>(`/reports?project_id=${projectId}`);
      setRows(data.items);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function generate() {
    if (!projectId) {
      setToast({ msg: "اختر مشروعاً أولاً", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      const data = await api.post<GenerateResult>("/reports", {
        project_id: projectId,
        title,
        report_type: type,
        formats,
      });
      setResult(data);
      setToast({ msg: "تم إنشاء التقرير", tone: "ok" });
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title="إنشاء تقرير" subtitle="ملخص تنفيذي + تفاصيل فنية + أدلة + توصيات" actions={<Sparkles size={16} className="text-cyan-300" />}>
        <div className="space-y-3">
          <Field label="المشروع">
            <select className="w-full" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              {projects.map((project) => (
                <option key={project.id} value={project.id}>{project.name} — {project.code}</option>
              ))}
            </select>
          </Field>
          <Field label="عنوان التقرير">
            <input className="w-full" value={title} onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <Field label="النوع">
            <select className="w-full" value={type} onChange={(e) => setType(e.target.value)}>
              <option value="technical">فني مفصّل</option>
              <option value="executive">تنفيذي</option>
            </select>
          </Field>
          <Field label="الصيغ">
            <div className="flex flex-wrap gap-3 text-xs">
              {["pdf", "html", "csv", "json"].map((fmt) => (
                <label key={fmt} className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={formats.includes(fmt)}
                    onChange={(e) => setFormats((current) => (e.target.checked ? [...current, fmt] : current.filter((item) => item !== fmt)))}
                  />
                  {fmt.toUpperCase()}
                </label>
              ))}
            </div>
          </Field>
          <Button className="w-full" onClick={generate} loading={busy}>
            <FileText size={15} /> إنشاء التقرير
          </Button>
          <p className="text-[11px] leading-relaxed text-muted">
            التقرير يحتوي: ملخصاً تنفيذياً، نطاق الفحص، الأصول، الثغرات بالأدلة، مستوى الخطورة (CVSS)، التوصيات، وحالة
            المعالجة. PDF يُنتج عبر محرك التصيير المثبّت على الخادم.
          </p>
        </div>
      </Card>

      <div className="space-y-4 xl:col-span-2">
        {result && (
          <Card title="التقرير الجديد" subtitle={`${result.summary.total} نتيجة · مؤشر مخاطر ${result.summary.risk_score}`}>
            <div className="mb-3 flex flex-wrap gap-2">
              {(["critical", "high", "medium", "low", "info"] as const).map((severity) => (
                <span key={severity} className="flex items-center gap-1.5">
                  <SeverityBadge severity={severity} />
                  <span className="mono text-xs text-muted">{result.summary.by_severity[severity] ?? 0}</span>
                </span>
              ))}
            </div>
            <div className="flex flex-wrap gap-2">
              {Object.entries(result.downloads).map(([fmt, url]) => (
                <Button key={fmt} variant="subtle" size="sm" onClick={() => void downloadFile(url, `report-${result.id.slice(0, 8)}.${fmt}`)}>
                  <Download size={13} /> {fmt.toUpperCase()}
                </Button>
              ))}
            </div>
          </Card>
        )}

        <Card title="التقارير السابقة" subtitle={`${rows.length} تقرير`}>
          {loading ? (
            <Spinner />
          ) : rows.length === 0 ? (
            <Empty title="لا تقارير بعد" hint="أنشئ أول تقرير من النموذج المجاور." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-right text-xs">
                <thead className="text-[11px] text-muted">
                  <tr className="border-b border-line">
                    <th className="px-2 py-2">العنوان</th>
                    <th className="px-2 py-2">النوع</th>
                    <th className="px-2 py-2">النتائج</th>
                    <th className="px-2 py-2">الصيغ</th>
                    <th className="px-2 py-2">التاريخ</th>
                    <th className="px-2 py-2">تنزيل</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr key={row.id} className="border-b border-line/50">
                      <td className="max-w-[220px] truncate px-2 py-2 text-slate-200">{row.title}</td>
                      <td className="px-2 py-2 text-muted">{row.type}</td>
                      <td className="mono px-2 py-2">{String(row.summary?.total ?? "—")}</td>
                      <td className="px-2 py-2 mono text-[10px] text-muted">{row.formats.join(" · ")}</td>
                      <td className="px-2 py-2 text-[11px] text-muted">{new Date(row.created_at).toLocaleString("ar")}</td>
                      <td className="px-2 py-2">
                        <div className="flex gap-1">
                          {row.formats.map((fmt) => (
                            <button
                              key={fmt}
                              onClick={() => void downloadFile(`/reports/${row.id}/download/${fmt}`, `report-${row.id.slice(0, 8)}.${fmt}`)}
                              className="rounded border border-line px-1.5 py-0.5 text-[10px] text-cyan-300 hover:bg-cyan-500/10"
                            >
                              {fmt}
                            </button>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </div>

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
