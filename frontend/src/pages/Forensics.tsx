import { useCallback, useEffect, useState } from "react";
import { Fingerprint, FolderOpen, Upload } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { CaseItem, EvidenceItem } from "../lib/types";
import { useProjects } from "../lib/hooks";
import { Button, Card, Empty, Field, KeyValue, Modal, Spinner, Toast } from "../components/ui";

export default function Forensics() {
  const { projects } = useProjects();
  const [projectId, setProjectId] = useState("");
  const [cases, setCases] = useState<CaseItem[]>([]);
  const [selected, setSelected] = useState<CaseItem | null>(null);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [detail, setDetail] = useState<EvidenceItem | null>(null);
  const [timeline, setTimeline] = useState<{ at?: string; event?: string; actor?: string; detail?: string }[]>([]);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  useEffect(() => {
    if (!projectId && projects.length > 0) setProjectId(projects[0].id);
  }, [projects, projectId]);

  const loadCases = useCallback(async () => {
    try {
      const data = await api.get<{ items: CaseItem[] }>(`/cases${projectId ? `?project_id=${projectId}` : ""}`);
      setCases(data.items);
      setSelected((current) => current ?? data.items[0] ?? null);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLoading(false);
    }
  }, [projectId]);

  const loadEvidence = useCallback(async (caseId: string) => {
    try {
      const data = await api.get<{ items: EvidenceItem[] }>(`/cases/${caseId}/evidence`);
      setEvidence(data.items);
      const timelineData = await api.get<{ events: { at?: string; event?: string; actor?: string; detail?: string }[] }>(
        `/cases/${caseId}/timeline`,
      );
      setTimeline(timelineData.events);
    } catch {
      setEvidence([]);
    }
  }, []);

  useEffect(() => {
    void loadCases();
  }, [loadCases]);

  useEffect(() => {
    if (selected) void loadEvidence(selected.id);
  }, [selected, loadEvidence]);

  async function createCase() {
    if (!title.trim()) {
      setToast({ msg: "أدخل عنوان القضية", tone: "error" });
      return;
    }
    setBusy(true);
    try {
      const created = await api.post<CaseItem>("/cases", { title: title.trim(), project_id: projectId || null });
      setTitle("");
      setToast({ msg: `تم إنشاء القضية ${created.case_number}`, tone: "ok" });
      await loadCases();
      setSelected(created);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function uploadEvidence(file: File) {
    if (!selected) return;
    const form = new FormData();
    form.append("file", file);
    form.append("notes", "استلام عبر وحدة الفورنسك");
    setBusy(true);
    try {
      await api.upload(`/cases/${selected.id}/evidence`, form);
      setToast({ msg: "تم استلام الدليل وحساب البصمات", tone: "ok" });
      await loadEvidence(selected.id);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function addCustody(evidenceId: string, action: string) {
    try {
      await api.post(`/evidence/${evidenceId}/custody`, { action, note: "إجراء يدوي من الواجهة" });
      if (selected) await loadEvidence(selected.id);
      setToast({ msg: "تم تسجيل إجراء في سلسلة العهدة", tone: "ok" });
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-4">
        <Card title="القضايا" subtitle={`${cases.length} قضية`} className="xl:col-span-1" actions={<FolderOpen size={15} className="text-cyan-300" />}>
          <div className="space-y-2">
            <Field label="المشروع">
              <select className="w-full" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
                <option value="">بدون مشروع</option>
                {projects.map((project) => (
                  <option key={project.id} value={project.id}>{project.name}</option>
                ))}
              </select>
            </Field>
            <Field label="قضية جديدة">
              <input className="w-full" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="عنوان القضية" />
            </Field>
            <Button onClick={createCase} loading={busy} className="w-full">إنشاء قضية</Button>
          </div>

          <div className="mt-3 space-y-1.5 border-t border-line pt-3">
            {loading ? (
              <Spinner />
            ) : cases.length === 0 ? (
              <p className="text-xs text-muted">لا قضايا بعد.</p>
            ) : (
              cases.map((item) => (
                <button
                  key={item.id}
                  onClick={() => setSelected(item)}
                  className={`w-full rounded-lg border px-2.5 py-2 text-right text-xs ${
                    selected?.id === item.id ? "border-cyan-400/40 bg-cyan-500/10 text-cyan-100" : "border-line text-slate-300 hover:bg-white/5"
                  }`}
                >
                  <div className="mono text-[10px] text-muted">{item.case_number}</div>
                  <div className="truncate">{item.title}</div>
                </button>
              ))
            )}
          </div>
        </Card>

        <Card className="xl:col-span-3" title={selected ? `الأدلة — ${selected.case_number}` : "الأدلة"} subtitle={selected?.description || "اختر قضية لعرض الأدلة"} actions={<Fingerprint size={15} className="text-cyan-300" />}>
          {!selected ? (
            <Empty title="لا قضية محددة" hint="أنشئ قضية أو اختر واحدة من القائمة." />
          ) : (
            <>
              <label className="flex cursor-pointer flex-col items-center justify-center gap-1.5 rounded-xl border border-dashed border-line bg-panel2/30 px-4 py-6 text-center hover:border-cyan-400/40">
                <Upload size={18} className="text-cyan-300" />
                <span className="text-xs text-slate-200">إضافة دليل (ملف) — يُحسب SHA-256 وسلسلة العهدة فوراً</span>
                <input
                  type="file"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void uploadEvidence(file);
                    e.target.value = "";
                  }}
                />
              </label>

              <div className="mt-3 space-y-2">
                {evidence.length === 0 ? (
                  <p className="text-xs text-muted">لا أدلة في هذه القضية بعد.</p>
                ) : (
                  evidence.map((item) => (
                    <div key={item.id} className="rounded-lg border border-line bg-panel2/40 p-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate text-xs text-slate-100">{item.filename}</div>
                          <div className="mono text-[10px] text-muted">
                            {item.file_type} · {(item.size / 1024).toFixed(1)} KB · H={item.entropy}
                          </div>
                        </div>
                        <div className="flex gap-1.5">
                          <Button size="sm" variant="ghost" onClick={() => setDetail(item)}>تفاصيل</Button>
                          <Button size="sm" variant="subtle" onClick={() => void addCustody(item.id, "reviewed")}>تسجيل مراجعة</Button>
                        </div>
                      </div>
                      <div className="mono mt-1.5 truncate text-[10px] text-cyan-300/80" dir="ltr">{item.sha256}</div>
                    </div>
                  ))
                )}
              </div>

              <div className="mt-4 border-t border-line pt-3">
                <h4 className="mb-1.5 text-[11px] uppercase tracking-wide text-muted">الخط الزمني</h4>
                <ul className="space-y-1 text-[11px]">
                  {timeline.length === 0 && <li className="text-muted">لا أحداث.</li>}
                  {timeline.map((event, index) => (
                    <li key={index} className="flex gap-2 text-slate-300">
                      <span className="mono w-36 shrink-0 text-[10px] text-muted">{event.at ?? "—"}</span>
                      <span className="text-cyan-300/80">{event.event}</span>
                      <span className="truncate text-muted">{event.detail ?? ""}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </>
          )}
        </Card>
      </div>

      {detail && (
        <Modal title={`دليل — ${detail.filename}`} onClose={() => setDetail(null)} wide>
          <div className="space-y-3 text-xs">
            <KeyValue
              rows={[
                ["الحجم", `${(detail.size / 1024).toFixed(1)} KB`],
                ["النوع", detail.file_type],
                ["Entropy", String(detail.entropy)],
                ["MD5", <span className="mono text-[10px]" dir="ltr">{detail.md5}</span>],
                ["SHA-1", <span className="mono text-[10px]" dir="ltr">{detail.sha1}</span>],
                ["SHA-256", <span className="mono text-[10px]" dir="ltr">{detail.sha256}</span>],
                ["المُستلِم", detail.acquired_by],
              ]}
            />
            <div>
              <div className="mb-1 text-[11px] text-muted">سلسلة العهدة (Chain of Custody)</div>
              <ol className="space-y-1">
                {detail.custody.map((event, index) => (
                  <li key={index} className="rounded border border-line bg-panel2/40 p-2">
                    <span className="mono text-[10px] text-muted">{event.at}</span> · <span className="text-cyan-300">{event.action}</span> ·{" "}
                    <span className="text-slate-300">{event.actor}</span>
                    <div className="text-[10px] text-muted">{event.note}</div>
                  </li>
                ))}
              </ol>
            </div>
            <div>
              <div className="mb-1 text-[11px] text-muted">البيانات الوصفية</div>
              <pre className="mono max-h-48 overflow-auto rounded border border-line bg-black/40 p-2 text-[10px] text-slate-300" dir="ltr">
                {JSON.stringify(detail.metadata_json, null, 2)}
              </pre>
            </div>
          </div>
        </Modal>
      )}

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
