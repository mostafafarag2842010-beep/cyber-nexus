import { useCallback, useEffect, useState } from "react";
import { PackageSearch, RefreshCw, Smartphone, Upload } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { Device, Paged } from "../lib/types";
import { useProjects } from "../lib/hooks";
import { Button, Card, Empty, Field, KeyValue, Modal, SeverityBadge, Spinner, StatusPill, Toast } from "../components/ui";
import { JobPanel } from "../components/JobPanel";

interface ApkRow {
  job_id: string;
  filename: string;
  status: string;
  progress: number;
  package_name: string;
  version_name: string;
  risk_score: number;
  findings: number;
  sha256: string;
  dangerous_permissions: number;
  exported_components: number;
  created_at: string;
}

interface ApkDetail {
  package_name?: string;
  version_name?: string;
  min_sdk?: number;
  target_sdk?: number;
  risky_apis?: { label: string; severity: string; api: string }[];
  dangerous_permissions?: { permission: string; severity: string; label: string }[];
  exported_components?: { type: string; name: string }[];
  urls?: string[];
  secrets?: { type: string; value: string }[];
  findings?: { title: string; severity: "critical" | "high" | "medium" | "low" | "info"; description: string }[];
  risk_score?: number;
  apk_entropy?: number;
}

export default function Android() {
  const { projects } = useProjects();
  const [projectId, setProjectId] = useState("");
  const [devices, setDevices] = useState<Device[]>([]);
  const [adbAvailable, setAdbAvailable] = useState(true);
  const [loading, setLoading] = useState(true);
  const [serial, setSerial] = useState("");
  const [model, setModel] = useState("");
  const [apks, setApks] = useState<ApkRow[]>([]);
  const [detail, setDetail] = useState<ApkDetail | null>(null);
  const [busy, setBusy] = useState(false);
  const [logcat, setLogcat] = useState("");
  const [logJob, setLogJob] = useState("");
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  const loadDevices = useCallback(async (refresh = false) => {
    try {
      const data = await api.get<{ items: Device[]; adb_available: boolean }>(
        `/android/devices?refresh=${refresh}${projectId ? `&project_id=${projectId}` : ""}`,
      );
      setDevices(data.items);
      setAdbAvailable(data.adb_available);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  const loadApks = useCallback(async () => {
    if (!projectId) return;
    try {
      const data = await api.get<{ items: ApkRow[] }>(`/android/apk?project_id=${projectId}`);
      setApks(data.items);
    } catch {
      /* empty */
    }
  }, [projectId]);

  useEffect(() => {
    void loadDevices();
    void loadApks();
  }, [loadDevices, loadApks]);

  async function registerDevice() {
    if (!serial.trim() || !projectId) {
      setToast({ msg: "أدخل الرقم التسلسلي واختر المشروع", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      await api.post("/android/devices/register", {
        serial: serial.trim(),
        model: model.trim(),
        project_id: projectId,
        authorized: true,
      });
      setToast({ msg: "تم تسجيل الجهاز كمصرّح به", tone: "ok" });
      setSerial("");
      setModel("");
      await loadDevices();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function assess(device: Device) {
    try {
      await api.post(`/android/devices/${device.serial}/assess`, { project_id: projectId });
      setToast({ msg: "تم إرسال مهمة تقييم الجهاز", tone: "ok" });
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  async function uploadApk(file: File) {
    if (!projectId) {
      setToast({ msg: "اختر مشروعاً أولاً", tone: "error" });
      return;
    }
    const form = new FormData();
    form.append("file", file);
    form.append("project_id", projectId);
    setBusy(true);
    try {
      await api.upload("/android/apk", form);
      setToast({ msg: "تم رفع APK وبدء التحليل", tone: "ok" });
      await loadApks();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function analyzeLogs() {
    if (!projectId || !logcat.trim()) {
      setToast({ msg: "اختر مشروعاً وألصق محتوى logcat", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      const job = await api.post<{ id: string }>("/scans", {
        project_id: projectId,
        module: "android_logs",
        params: { logcat },
      });
      setLogJob(job.id);
      setToast({ msg: "بدأ تحليل السجلات", tone: "ok" });
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function openDetail(jobId: string) {
    try {
      const job = await api.get<{ result: ApkDetail }>(`/scans/${jobId}`);
      setDetail(job.result);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  return (
    <div className="space-y-4">
      <Card title="المشروع" subtitle="التقييم مرتبط بأصول المشروع وموافقاته">
        <select className="max-w-md" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
          {projects.map((project) => (
            <option key={project.id} value={project.id}>{project.name} — {project.code}</option>
          ))}
        </select>
      </Card>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card
          title="الأجهزة المصرّح بها"
          subtitle={adbAvailable ? "قراءة من ADB المحلي" : "adb غير متاح على هذا الخادم — سجّل يدوياً أو ارفع APK"}
          actions={
            <Button variant="ghost" size="sm" onClick={() => void loadDevices(true)}>
              <RefreshCw size={13} /> تحديث
            </Button>
          }
        >
          {loading ? (
            <Spinner />
          ) : devices.length === 0 ? (
            <Empty title="لا أجهزة مسجّلة" hint="وصّل جهازاً بتصحيح USB مفعّل، أو سجّل الرقم التسلسلي يدوياً بعد التأكد من التفويض." icon={<Smartphone size={20} />} />
          ) : (
            <div className="space-y-2">
              {devices.map((device) => (
                <div key={device.id} className="rounded-lg border border-line bg-panel2/40 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="mono text-xs text-slate-100">{device.model || device.serial}</div>
                      <div className="text-[11px] text-muted">
                        {device.manufacturer} · Android {device.android_version || "?"} (SDK {device.sdk_level}) · {device.serial}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusPill status={device.authorized ? "approved" : "cancelled"} />
                      <Button size="sm" variant="ghost" onClick={() => void assess(device)}>تقييم</Button>
                    </div>
                  </div>
                  {Object.keys(device.posture).length > 0 && (
                    <div className="mt-2">
                      <KeyValue
                        rows={[
                          ["SELinux", String(device.posture.selinux ?? "—")],
                          ["adb", device.posture.adb_enabled ? "مفعّل" : "معطّل"],
                          ["مؤشر المخاطر", String(device.posture.risk_score ?? "—")],
                        ]}
                      />
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="mt-4 grid gap-2 border-t border-line pt-3 sm:grid-cols-3">
            <Field label="الرقم التسلسلي">
              <input className="w-full mono" value={serial} onChange={(e) => setSerial(e.target.value)} placeholder="R58M..." />
            </Field>
            <Field label="الطراز (اختياري)">
              <input className="w-full" value={model} onChange={(e) => setModel(e.target.value)} />
            </Field>
            <div className="flex items-end">
              <Button onClick={registerDevice} loading={busy} className="w-full">تسجيل كمصرّح</Button>
            </div>
          </div>
        </Card>

        <Card title="تحليل APK" subtitle="تحليل ثابت: مانيفست، صلاحيات، مكوّنات مُصدَّرة، أسرار، واجهات خطرة" actions={<PackageSearch size={15} className="text-cyan-300" />}>
          <label className="flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-line bg-panel2/30 px-4 py-8 text-center hover:border-cyan-400/40">
            <Upload size={20} className="text-cyan-300" />
            <span className="text-xs text-slate-200">اسحب ملف APK أو اضغط للاختيار</span>
            <span className="text-[11px] text-muted">لا يُنفَّذ التطبيق إطلاقاً — فك حزمة وتحليل فقط</span>
            <input
              type="file"
              accept=".apk"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void uploadApk(file);
                e.target.value = "";
              }}
            />
          </label>

          <div className="mt-3 space-y-2">
            {apks.length === 0 ? (
              <p className="text-xs text-muted">لا تحليلات بعد.</p>
            ) : (
              apks.map((apk) => (
                <button
                  key={apk.job_id}
                  onClick={() => void openDetail(apk.job_id)}
                  className="flex w-full items-center justify-between gap-2 rounded-lg border border-line bg-panel2/40 p-2.5 text-right hover:border-cyan-400/40"
                >
                  <div className="min-w-0">
                    <div className="truncate text-xs text-slate-100">{apk.package_name || apk.filename}</div>
                    <div className="text-[11px] text-muted">
                      v{apk.version_name || "?"} · {apk.dangerous_permissions} صلاحية خطرة · {apk.findings} نتيجة
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className={`mono text-sm font-semibold ${apk.risk_score >= 60 ? "text-rose-300" : apk.risk_score >= 30 ? "text-amber-300" : "text-emerald-300"}`}>
                      {apk.risk_score}
                    </span>
                    <StatusPill status={apk.status} />
                  </div>
                </button>
              ))
            )}
          </div>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card title="تحليل سجلات النظام (logcat)" subtitle="مؤشرات root، ADB، حقن كود، اعتراض SMS، انهيارات، IOCs">
          <textarea
            className="mono h-40 w-full text-[10px] leading-relaxed"
            dir="ltr"
            placeholder="adb logcat -d > logcat.txt ثم ألصق المحتوى هنا"
            value={logcat}
            onChange={(e) => setLogcat(e.target.value)}
          />
          <Button className="mt-2" onClick={analyzeLogs} loading={busy}>تحليل السجلات</Button>
        </Card>
        <Card title="نتيجة تحليل السجلات">{logJob ? <JobPanel jobId={logJob} /> : <p className="text-xs text-muted">لم يُحلَّل أي سجل بعد.</p>}</Card>
      </div>

      {detail && (
        <Modal title={`تحليل APK — ${detail.package_name ?? ""}`} onClose={() => setDetail(null)} wide>
          <div className="space-y-3 text-xs">
            <KeyValue
              rows={[
                ["الحزمة", detail.package_name ?? "—"],
                ["الإصدار", detail.version_name ?? "—"],
                ["minSdk / targetSdk", `${detail.min_sdk ?? "?"} / ${detail.target_sdk ?? "?"}`],
                ["مؤشر الخطر", <span className="mono">{detail.risk_score ?? 0}/100</span>],
              ]}
            />

            {(detail.secrets ?? []).length > 0 && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5">
                <div className="mb-1 font-medium text-rose-200">أسرار مضمّنة</div>
                <ul className="mono space-y-0.5 text-[10px] text-rose-100/90">
                  {(detail.secrets ?? []).map((secret, index) => (
                    <li key={index}>{secret.type}: {secret.value}</li>
                  ))}
                </ul>
              </div>
            )}

            {(detail.dangerous_permissions ?? []).length > 0 && (
              <div>
                <div className="mb-1 text-[11px] text-muted">صلاحيات خطرة ({detail.dangerous_permissions?.length})</div>
                <div className="flex flex-wrap gap-1">
                  {(detail.dangerous_permissions ?? []).map((perm) => (
                    <span key={perm.permission} className="rounded border border-line px-1.5 py-0.5 text-[10px] text-slate-300">
                      {perm.label} <SeverityBadge severity={perm.severity as "critical" | "high" | "medium" | "low" | "info"} />
                    </span>
                  ))}
                </div>
              </div>
            )}

            {(detail.findings ?? []).length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[11px] text-muted">النتائج</div>
                {(detail.findings ?? []).map((finding, index) => (
                  <div key={index} className="rounded border border-line bg-panel2/40 p-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] text-slate-200">{finding.title}</span>
                      <SeverityBadge severity={finding.severity} />
                    </div>
                    <p className="mt-0.5 text-[10px] text-muted">{finding.description}</p>
                  </div>
                ))}
              </div>
            )}

            {(detail.urls ?? []).length > 0 && (
              <div>
                <div className="mb-1 text-[11px] text-muted">عناوين مضمّنة</div>
                <pre className="mono max-h-32 overflow-auto rounded border border-line bg-black/40 p-2 text-[10px] text-slate-300" dir="ltr">
                  {(detail.urls ?? []).join("\n")}
                </pre>
              </div>
            )}
          </div>
        </Modal>
      )}

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
