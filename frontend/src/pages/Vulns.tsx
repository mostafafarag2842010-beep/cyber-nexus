import { useEffect, useState } from "react";
import { BadgeAlert, Search, Zap } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { VulnItem } from "../lib/types";
import { Button, Card, Empty, Modal, SeverityBadge, Spinner, Toast } from "../components/ui";

export default function Vulns() {
  const [query, setQuery] = useState("");
  const [rows, setRows] = useState<VulnItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [detail, setDetail] = useState<VulnItem | null>(null);
  const [liveBusy, setLiveBusy] = useState(false);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  async function load(text = "") {
    setLoading(true);
    try {
      const data = await api.get<{ items: VulnItem[] }>(`/vuln-intel?limit=100${text ? `&q=${encodeURIComponent(text)}` : ""}`);
      setRows(data.items);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function fetchLive(cveId: string) {
    setLiveBusy(true);
    try {
      const data = await api.get<VulnItem>(`/vuln-intel/${cveId}?live=true`);
      setDetail(data);
      setToast({ msg: "تم تحديث البيانات من NVD", tone: "ok" });
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLiveBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <Card title="استخبارات الثغرات (CVE)" subtitle="قاعدة محلية دقيقة + إثراء مباشر من NVD عند الطلب" actions={<BadgeAlert size={16} className="text-amber-300" />}>
        <div className="flex flex-wrap gap-2">
          <div className="relative flex-1">
            <Search size={15} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-muted" />
            <input
              className="w-full pr-9"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void load(query.trim());
              }}
              placeholder="CVE-2021-44228 أو Log4j أو Exchange"
            />
          </div>
          <Button onClick={() => void load(query.trim())}>بحث</Button>
        </div>
      </Card>

      <Card title={`النتائج (${rows.length})`} subtitle="مرتبة حسب درجة CVSS">
        {loading ? (
          <Spinner />
        ) : rows.length === 0 ? (
          <Empty title="لا نتائج" hint="جرّب معرف CVE أو اسم منتج." />
        ) : (
          <div className="space-y-2">
            {rows.map((row) => (
              <button
                key={row.cve_id}
                onClick={() => setDetail(row)}
                className="w-full rounded-lg border border-line bg-panel2/40 p-3 text-right hover:border-cyan-400/40"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="mono text-[11px] text-cyan-300">{row.cve_id}</span>
                    <span className="text-xs text-slate-200">{row.title}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={row.severity} score={row.cvss_score} />
                  </div>
                </div>
                <p className="mt-1 line-clamp-2 text-[11px] text-muted">{row.description}</p>
                {row.affected.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {row.affected.map((item) => (
                      <span key={item} className="rounded border border-line px-1.5 py-0.5 mono text-[10px] text-muted">{item}</span>
                    ))}
                  </div>
                )}
              </button>
            ))}
          </div>
        )}
      </Card>

      {detail && (
        <Modal title={`${detail.cve_id} — ${detail.title}`} onClose={() => setDetail(null)} wide>
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={detail.severity} score={detail.cvss_score} />
              {detail.cwe_id && <span className="rounded border border-line px-1.5 py-0.5 mono text-[10px]">{detail.cwe_id}</span>}
              {detail.cvss_vector && <span className="mono text-[10px] text-muted" dir="ltr">{detail.cvss_vector}</span>}
            </div>
            <p className="leading-relaxed text-slate-300">{detail.description}</p>
            {detail.affected.length > 0 && (
              <div>
                <div className="mb-1 text-[11px] text-muted">الإصدارات المتأثرة</div>
                <ul className="list-inside list-disc text-[11px] text-slate-300">
                  {detail.affected.map((item) => <li key={item} className="mono">{item}</li>)}
                </ul>
              </div>
            )}
            {detail.references.length > 0 && (
              <div>
                <div className="mb-1 text-[11px] text-muted">المراجع</div>
                <ul className="space-y-0.5 text-[11px]">
                  {detail.references.map((ref) => (
                    <li key={ref}>
                      <a href={ref} target="_blank" rel="noreferrer" className="break-all text-cyan-300 hover:underline" dir="ltr">{ref}</a>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <Button variant="ghost" loading={liveBusy} onClick={() => void fetchLive(detail.cve_id)}>
              <Zap size={14} /> جلب مباشر من NVD
            </Button>
          </div>
        </Modal>
      )}

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
