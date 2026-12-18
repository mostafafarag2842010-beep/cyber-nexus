import { useEffect, useState } from "react";
import { Globe, Lock, ShieldCheck } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { ScanJob } from "../lib/types";
import { useProjects } from "../lib/hooks";
import { JobPanel } from "../components/JobPanel";
import { Button, Card, Field, Toast } from "../components/ui";

export default function WebApi() {
  const { projects } = useProjects();
  const [projectId, setProjectId] = useState("");
  const [url, setUrl] = useState("https://example.com");
  const [endpoints, setEndpoints] = useState("/api/health");
  const [jwt, setJwt] = useState("");
  const [active, setActive] = useState(false);
  const [jobId, setJobId] = useState("");
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  async function run() {
    if (!projectId) {
      setToast({ msg: "اختر مشروعاً أولاً", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      const job = await api.post<ScanJob>("/scans", {
        project_id: projectId,
        module: "web",
        target: url.trim(),
        params: {
          api_endpoints: endpoints.split(",").map((s) => s.trim()).filter(Boolean),
          active,
          jwt_token: jwt.trim() || undefined,
        },
      });
      setJobId(job.id);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="فحص تطبيق ويب / API" subtitle="ترويسات، TLS، كوكيز، CORS، مسارات مكشوفة، مصادقة API" actions={<Globe size={16} className="text-cyan-300" />}>
        <div className="space-y-3">
          <Field label="المشروع">
            <select className="w-full" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              {projects.map((project) => (
                <option key={project.id} value={project.id}>{project.name}</option>
              ))}
            </select>
          </Field>
          <Field label="الرابط" hint="يجب أن يكون الأصل مسجّلاً ومصرّحاً به في المشروع">
            <input className="w-full mono" value={url} onChange={(e) => setUrl(e.target.value)} dir="ltr" />
          </Field>
          <Field label="نقاط API (مفصولة بفاصلة)" hint="تُطلب دون مصادقة لاكتشاف الوصول المفتوح">
            <input className="w-full mono text-[11px]" value={endpoints} onChange={(e) => setEndpoints(e.target.value)} dir="ltr" />
          </Field>
          <Field label="JWT للتحليل (اختياري)">
            <input className="w-full mono text-[11px]" value={jwt} onChange={(e) => setJwt(e.target.value)} dir="ltr" />
          </Field>
          <label className="flex items-start gap-2 text-xs text-slate-300">
            <input type="checkbox" className="mt-0.5 h-4 w-4 rounded border-line bg-panel2" checked={active} onChange={(e) => setActive(e.target.checked)} />
            <span>
              فحوصات نشطة آمنة
              <span className="block text-[11px] text-muted">انعكاس وسيط بعلامة غير مؤذية + تحويل مفتوح. لا حقن ولا استغلال.</span>
            </span>
          </label>
          <Button onClick={run} loading={busy}>
            <ShieldCheck size={15} /> تشغيل الفحص
          </Button>
          <p className="flex items-center gap-1.5 text-[11px] text-muted">
            <Lock size={12} /> معدّل الطلبات محدود، وكل نتيجة مرتبطة بدليل تقني.
          </p>
        </div>
      </Card>

      <Card title="النتائج" subtitle="تُحدَّث تلقائياً">
        {jobId ? <JobPanel jobId={jobId} /> : <p className="text-xs text-muted">لم يُشغَّل فحص بعد.</p>}
      </Card>

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
