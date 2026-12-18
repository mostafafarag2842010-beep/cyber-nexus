import { useCallback, useEffect, useState } from "react";
import { Database, Download, Sparkles } from "lucide-react";
import { api, downloadFile, errorText } from "../lib/api";
import type { DatasetItem } from "../lib/types";
import { useProjects } from "../lib/hooks";
import { Button, Card, Field, Spinner, Toast } from "../components/ui";

const DATASETS = [
  { key: "customers", label: "عملاء / أشخاص" },
  { key: "people", label: "موظفون" },
  { key: "companies", label: "شركات" },
  { key: "transactions", label: "معاملات مالية" },
  { key: "api_payloads", label: "حمولات API" },
  { key: "health_records", label: "سجلات صحية" },
];

interface GenerateResponse {
  id: string;
  records: number;
  summary: { notice: string; fields: string[] };
  sample: Record<string, unknown>[];
  downloads: Record<string, string>;
}

export default function TestData() {
  const { projects } = useProjects();
  const [projectId, setProjectId] = useState("");
  const [dataset, setDataset] = useState("customers");
  const [count, setCount] = useState(50);
  const [seed, setSeed] = useState("42");
  const [locale, setLocale] = useState("mixed");
  const [formats, setFormats] = useState<string[]>(["json", "csv"]);
  const [result, setResult] = useState<GenerateResponse | null>(null);
  const [history, setHistory] = useState<DatasetItem[]>([]);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  const loadHistory = useCallback(async () => {
    try {
      const data = await api.get<{ items: DatasetItem[] }>("/tools/test-data");
      setHistory(data.items);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function generate() {
    setBusy(true);
    try {
      const data = await api.post<GenerateResponse>("/tools/test-data", {
        dataset,
        count: Number(count),
        seed: seed ? Number(seed) : null,
        locale,
        formats,
        name: `dataset-${dataset}`,
        project_id: projectId || null,
      });
      setResult(data);
      setToast({ msg: `تم توليد ${data.records} سجلاً اصطناعياً`, tone: "ok" });
      await loadHistory();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title="مولّد بيانات الاختبار" subtitle="بيانات اصطناعية بنطاقات محجوزة رسمياً — لا تختلط أبداً ببيانات العملاء" actions={<Sparkles size={16} className="text-cyan-300" />}>
        <div className="space-y-3">
          <Field label="المشروع (اختياري)">
            <select className="w-full" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              <option value="">بدون مشروع</option>
              {projects.map((project) => (
                <option key={project.id} value={project.id}>{project.name}</option>
              ))}
            </select>
          </Field>
          <Field label="نوع البيانات">
            <select className="w-full" value={dataset} onChange={(e) => setDataset(e.target.value)}>
              {DATASETS.map((item) => (
                <option key={item.key} value={item.key}>{item.label}</option>
              ))}
            </select>
          </Field>
          <div className="grid grid-cols-2 gap-2">
            <Field label="عدد السجلات">
              <input className="w-full mono" type="number" min={1} max={10000} value={count} onChange={(e) => setCount(Number(e.target.value))} />
            </Field>
            <Field label="Seed (ثابت = نفس النتيجة)">
              <input className="w-full mono" value={seed} onChange={(e) => setSeed(e.target.value)} />
            </Field>
          </div>
          <Field label="اللغة">
            <select className="w-full" value={locale} onChange={(e) => setLocale(e.target.value)}>
              <option value="mixed">مختلط</option>
              <option value="ar">عربي</option>
              <option value="en">إنجليزي</option>
            </select>
          </Field>
          <Field label="الصيغ">
            <div className="flex gap-3 text-xs">
              {["json", "csv", "sql"].map((fmt) => (
                <label key={fmt} className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    className="h-4 w-4"
                    checked={formats.includes(fmt)}
                    onChange={(e) =>
                      setFormats((current) => (e.target.checked ? [...current, fmt] : current.filter((item) => item !== fmt)))
                    }
                  />
                  {fmt.toUpperCase()}
                </label>
              ))}
            </div>
          </Field>
          <Button onClick={generate} loading={busy} className="w-full">
            <Database size={15} /> توليد
          </Button>
          <p className="text-[11px] leading-relaxed text-muted">
            النطاقات المستخدمة: example.com / test.invalid، عناوين 192.0.2.0/24 و198.51.100.0/24 و203.0.113.0/24،
            هواتف +1-555-01xx، أرقام بطاقات اختبار عامة. كل سجل يحمل <span className="mono">_synthetic: true</span>.
          </p>
        </div>
      </Card>

      <Card className="xl:col-span-2" title="المعاينة والتنزيل" subtitle={result ? `${result.records} سجل · ${result.summary.fields.length} حقل` : "لم يتم التوليد بعد"}>
        {result ? (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-2">
              {Object.entries(result.downloads).map(([fmt, url]) => (
                <Button
                  key={fmt}
                  variant="subtle"
                  size="sm"
                  onClick={() => void downloadFile(url, `synthetic-${result.id.slice(0, 8)}.${fmt}`)}
                >
                  <Download size={13} /> {fmt.toUpperCase()}
                </Button>
              ))}
            </div>
            <div className="overflow-x-auto rounded-lg border border-line">
              <table className="w-full text-right text-[10px]">
                <thead className="bg-panel2/60 text-muted">
                  <tr>
                    {result.summary.fields.slice(0, 6).map((field) => (
                      <th key={field} className="px-2 py-1.5 mono">{field}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {result.sample.map((row, index) => (
                    <tr key={index} className="border-t border-line/60">
                      {result.summary.fields.slice(0, 6).map((field) => (
                        <td key={field} className="max-w-[160px] truncate px-2 py-1 mono text-slate-300" dir="ltr">
                          {String(row[field] ?? "")}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="text-[11px] text-amber-200/80">{result.summary.notice}</p>
          </div>
        ) : (
          <p className="text-xs text-muted">اختر النوع والعدد ثم اضغط «توليد».</p>
        )}

        <div className="mt-4 border-t border-line pt-3">
          <h4 className="mb-2 text-[11px] uppercase tracking-wide text-muted">مجموعات سابقة</h4>
          {history.length === 0 ? (
            <p className="text-xs text-muted">لا توجد.</p>
          ) : (
            <ul className="space-y-1 text-[11px]">
              {history.slice(0, 8).map((item) => (
                <li key={item.id} className="flex items-center justify-between gap-2">
                  <span className="text-slate-300">{item.name} · <span className="mono">{item.records}</span></span>
                  <span className="text-muted">{new Date(item.created_at).toLocaleString("ar")}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </Card>

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
