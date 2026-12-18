import { useEffect, useState } from "react";
import { Network, Radar, ShieldCheck, Wifi } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { ScanJob } from "../lib/types";
import { useProjects } from "../lib/hooks";
import { JobPanel } from "../components/JobPanel";
import { Button, Card, Field, Toast } from "../components/ui";

const TABS = [
  { key: "firewall", label: "تقييم جدار الحماية", icon: ShieldCheck, hint: "ألصق مخرجات iptables-save / nft list ruleset / ufw status verbose" },
  { key: "connections", label: "اتصالات مشبوهة", icon: Radar, hint: "ألصق مخرجات ss -tunap أو netstat -an" },
  { key: "wifi", label: "تقييم Wi-Fi", icon: Wifi, hint: "CSV بأعمدة: ssid,encryption,wps (من مسح مصرّح به)" },
] as const;

const SAMPLE: Record<string, string> = {
  firewall: `*filter
:INPUT ACCEPT [0:0]
-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT
-A INPUT -s 0.0.0.0/0 -p tcp --dport 3306 -j ACCEPT
COMMIT`,
  connections: `State  Recv-Q Send-Q Local Address:Port  Peer Address:Port
ESTAB  0      0      10.0.0.5:51000     185.220.101.7:4444
ESTAB  0      0      10.0.0.5:51001     10.0.0.9:443`,
  wifi: `ssid,encryption,wps
CafeFree,OPEN,no
LegacyNet,WEP,yes
CorpSecure,WPA3-Enterprise,no`,
};

export default function NetworkTools() {
  const { projects } = useProjects();
  const [projectId, setProjectId] = useState("");
  const [tab, setTab] = useState<"firewall" | "connections" | "wifi">("firewall");
  const [content, setContent] = useState(SAMPLE.firewall);
  const [jobId, setJobId] = useState("");
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  function switchTab(next: "firewall" | "connections" | "wifi") {
    setTab(next);
    setContent(SAMPLE[next]);
    setJobId("");
  }

  async function run() {
    if (!projectId) {
      setToast({ msg: "اختر مشروعاً معتمداً أولاً", tone: "error" });
      return;
    }
    if (!content.trim()) {
      setToast({ msg: "الصق محتوى التحليل أولاً", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      const key = tab === "firewall" ? "ruleset" : tab === "connections" ? "table" : "survey";
      const job = await api.post<ScanJob>("/scans", {
        project_id: projectId,
        module: tab,
        params: { [key]: content },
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
      <Card title="تحليل إعدادات الشبكة" subtitle="تحليل محلي للمحتوى المصدَّر — لا يلمس الشبكة" actions={<Network size={16} className="text-cyan-300" />}>
        <div className="mb-3 flex flex-wrap gap-1.5">
          {TABS.map(({ key, label, icon: Icon }) => (
            <button
              key={key}
              onClick={() => switchTab(key)}
              className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] ${
                tab === key ? "border-cyan-400/50 bg-cyan-500/10 text-cyan-200" : "border-line text-muted hover:text-slate-200"
              }`}
            >
              <Icon size={13} /> {label}
            </button>
          ))}
        </div>

        <Field label="المشروع">
          <select className="w-full" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
            {projects.map((project) => (
              <option key={project.id} value={project.id}>{project.name}</option>
            ))}
          </select>
        </Field>

        <div className="mt-3">
          <label>{TABS.find((t) => t.key === tab)?.hint}</label>
          <textarea
            className="mono h-56 w-full text-[11px] leading-relaxed"
            dir="ltr"
            value={content}
            onChange={(e) => setContent(e.target.value)}
            spellCheck={false}
          />
        </div>

        <div className="mt-3 flex items-center gap-2">
          <Button onClick={run} loading={busy}>تشغيل التحليل</Button>
          <Button variant="ghost" onClick={() => setContent(SAMPLE[tab])}>مثال</Button>
        </div>
      </Card>

      <Card title="نتيجة التحليل" subtitle="يُحدَّث تلقائياً حتى الاكتمال">
        {jobId ? <JobPanel jobId={jobId} /> : <p className="text-xs text-muted">شغّل التحليل لعرض النتائج هنا.</p>}
      </Card>

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
