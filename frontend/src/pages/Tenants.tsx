import { useCallback, useEffect, useState } from "react";
import { Building2, CheckCircle2, Plus, Server, ShieldCheck } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { Asset, Client, Project } from "../lib/types";
import { useAssets } from "../lib/hooks";
import { Button, Card, Empty, Field, Spinner, StatusPill, Toast } from "../components/ui";

export default function Tenants() {
  const [clients, setClients] = useState<Client[]>([]);
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedClient, setSelectedClient] = useState("");
  const [selectedProject, setSelectedProject] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  const [clientName, setClientName] = useState("");
  const [clientCode, setClientCode] = useState("");
  const [docRef, setDocRef] = useState("");
  const [projectName, setProjectName] = useState("");
  const [projectCode, setProjectCode] = useState("");
  const [assetValue, setAssetValue] = useState("");
  const [assetType, setAssetType] = useState<Asset["asset_type"]>("domain");

  const { assets } = useAssets(selectedProject);

  const load = useCallback(async () => {
    try {
      const [clientsData, projectsData] = await Promise.all([
        api.get<{ items: Client[] }>("/clients?size=100"),
        api.get<{ items: Project[] }>("/projects?size=100"),
      ]);
      setClients(clientsData.items);
      setProjects(projectsData.items);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!selectedClient && clients.length > 0) setSelectedClient(clients[0].id);
    if (!selectedProject && projects.length > 0) setSelectedProject(projects[0].id);
  }, [clients, projects, selectedClient, selectedProject]);

  async function createClient() {
    setBusy(true);
    try {
      await api.post<Client>("/clients", { name: clientName.trim(), code: clientCode.trim().toUpperCase() });
      setClientName("");
      setClientCode("");
      setToast({ msg: "تم إنشاء العميل", tone: "ok" });
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function authorize() {
    if (!selectedClient || !docRef.trim()) {
      setToast({ msg: "اختر العميل وأدخل مرجع مستند التفويض", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      await api.post(`/clients/${selectedClient}/authorize`, { doc_ref: docRef.trim() });
      setDocRef("");
      setToast({ msg: "تم تسجيل تفويض العميل — يمكن الآن اعتماد المشاريع", tone: "ok" });
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function createProject() {
    if (!selectedClient || !projectName.trim() || !projectCode.trim()) {
      setToast({ msg: "اختر العميل وأدخل اسم المشروع ورمزه", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      await api.post<Project>("/projects", {
        client_id: selectedClient,
        name: projectName.trim(),
        code: projectCode.trim().toUpperCase(),
      });
      setProjectName("");
      setProjectCode("");
      setToast({ msg: "تم إنشاء المشروع (draft) — أضف أصولاً ثم اعتمده", tone: "ok" });
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function addAsset() {
    if (!selectedProject || !assetValue.trim()) {
      setToast({ msg: "اختر المشروع وأدخل قيمة الأصل", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      await api.post<Asset>(`/projects/${selectedProject}/assets`, {
        name: assetValue.trim(),
        asset_type: assetType,
        value: assetValue.trim(),
        authorized: true,
        authorization_ref: "UI-AUTH",
      });
      setAssetValue("");
      setToast({ msg: "تمت إضافة الأصل كمصرّح به", tone: "ok" });
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function advance(project: Project) {
    try {
      if (project.status === "draft") {
        await api.post(`/projects/${project.id}/submit`);
        setToast({ msg: "تم تقديم المشروع للاعتماد", tone: "ok" });
      } else if (project.status === "pending_approval") {
        await api.post(`/projects/${project.id}/approve`);
        setToast({ msg: "تم اعتماد المشروع — الفحص مسموح الآن", tone: "ok" });
      }
      await load();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  if (loading) return <Spinner />;

  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="العملاء" subtitle={`${clients.length} عميل`} actions={<Building2 size={15} className="text-cyan-300" />}>
          <div className="space-y-2">
            {clients.length === 0 ? (
              <Empty title="لا عملاء" hint="أضف عميلاً أولاً." />
            ) : (
              clients.map((client) => (
                <button
                  key={client.id}
                  onClick={() => setSelectedClient(client.id)}
                  className={`w-full rounded-lg border px-2.5 py-2 text-right ${
                    selectedClient === client.id ? "border-cyan-400/40 bg-cyan-500/10" : "border-line hover:bg-white/5"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs text-slate-100">{client.name}</span>
                    <span className="mono text-[10px] text-muted">{client.code}</span>
                  </div>
                  <div className="mt-1 flex items-center gap-1 text-[10px]">
                    {client.authorization_signed_at ? (
                      <span className="flex items-center gap-1 text-emerald-300"><CheckCircle2 size={11} /> تفويض موقّع</span>
                    ) : (
                      <span className="text-amber-300">بانتظار التفويض</span>
                    )}
                  </div>
                </button>
              ))
            )}
          </div>

          <div className="mt-3 space-y-2 border-t border-line pt-3">
            <Field label="عميل جديد — الاسم">
              <input className="w-full" value={clientName} onChange={(e) => setClientName(e.target.value)} />
            </Field>
            <Field label="الرمز">
              <input className="w-full mono" value={clientCode} onChange={(e) => setClientCode(e.target.value)} placeholder="ACME" />
            </Field>
            <Button variant="subtle" className="w-full" onClick={createClient} loading={busy}>
              <Plus size={14} /> إضافة عميل
            </Button>
          </div>
        </Card>

        <Card title="تفويض العميل" subtitle="بدون تفويض موقّع لا يمكن اعتماد أي مشروع" actions={<ShieldCheck size={15} className="text-emerald-300" />}>
          <Field label="مرجع مستند التفويض (LOA / عقد)">
            <input className="w-full mono" value={docRef} onChange={(e) => setDocRef(e.target.value)} placeholder="LOA-2026-014" />
          </Field>
          <Button className="mt-3 w-full" onClick={authorize} loading={busy}>تسجيل التفويض</Button>
          <p className="mt-2 text-[11px] leading-relaxed text-muted">
            يُخزَّن الوقت والمرجع في سجل التدقيق، ويُستخدم لاحقاً كشرط في بوابة النطاق لكل عملية فحص.
          </p>

          <div className="mt-4 border-t border-line pt-3">
            <Field label="مشروع جديد">
              <input className="w-full" value={projectName} onChange={(e) => setProjectName(e.target.value)} placeholder="اسم المشروع" />
            </Field>
            <div className="mt-2 flex gap-2">
              <input className="w-full mono" value={projectCode} onChange={(e) => setProjectCode(e.target.value)} placeholder="CODE-01" />
              <Button onClick={createProject} loading={busy}>إنشاء</Button>
            </div>
          </div>
        </Card>

        <Card title="المشاريع" subtitle={`${projects.length} مشروع`} actions={<Server size={15} className="text-cyan-300" />}>
          <div className="space-y-2">
            {projects.map((project) => (
              <div key={project.id} className="rounded-lg border border-line p-2.5">
                <button onClick={() => setSelectedProject(project.id)} className="w-full text-right">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs text-slate-100">{project.name}</span>
                    <StatusPill status={project.status} />
                  </div>
                  <div className="mono text-[10px] text-muted">{project.code}</div>
                </button>
                {(project.status === "draft" || project.status === "pending_approval") && (
                  <Button size="sm" variant="ghost" className="mt-2 w-full" onClick={() => void advance(project)}>
                    {project.status === "draft" ? "تقديم للاعتماد" : "اعتماد المشروع"}
                  </Button>
                )}
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card title={`أصول المشروع (${assets.length})`} subtitle="كل أصل يحتاج تفويضاً صريحاً قبل أي فحص">
        <div className="mb-3 grid gap-2 sm:grid-cols-4">
          <Field label="النوع">
            <select className="w-full" value={assetType} onChange={(e) => setAssetType(e.target.value as Asset["asset_type"])}>
              {["domain", "ip", "cidr", "url", "android", "host"].map((type) => (
                <option key={type} value={type}>{type}</option>
              ))}
            </select>
          </Field>
          <div className="sm:col-span-2">
            <Field label="القيمة">
              <input className="w-full mono" value={assetValue} onChange={(e) => setAssetValue(e.target.value)} placeholder="app.example.com / 10.0.0.0/24" />
            </Field>
          </div>
          <div className="flex items-end">
            <Button className="w-full" onClick={addAsset} loading={busy}>إضافة أصل</Button>
          </div>
        </div>

        {assets.length === 0 ? (
          <Empty title="لا أصول" hint="اختر مشروعاً من الأعلى ثم أضف أصلاً." />
        ) : (
          <table className="w-full text-right text-xs">
            <thead className="text-[11px] text-muted">
              <tr className="border-b border-line">
                <th className="px-2 py-2">القيمة</th>
                <th className="px-2 py-2">النوع</th>
                <th className="px-2 py-2">البيئة</th>
                <th className="px-2 py-2">الأهمية</th>
                <th className="px-2 py-2">مصرّح</th>
                <th className="px-2 py-2">مرجع التفويض</th>
              </tr>
            </thead>
            <tbody>
              {assets.map((asset) => (
                <tr key={asset.id} className="border-b border-line/50">
                  <td className="px-2 py-1.5 mono text-[11px]">{asset.value}</td>
                  <td className="px-2 py-1.5">{asset.asset_type}</td>
                  <td className="px-2 py-1.5">{asset.environment}</td>
                  <td className="px-2 py-1.5">{asset.criticality}</td>
                  <td className="px-2 py-1.5">
                    <span className={asset.authorized ? "text-emerald-300" : "text-amber-300"}>{asset.authorized ? "نعم" : "لا"}</span>
                  </td>
                  <td className="px-2 py-1.5 mono text-[10px] text-muted">{asset.authorization_ref || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
