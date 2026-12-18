import { useCallback, useEffect, useState } from "react";
import { RefreshCw, ScrollText } from "lucide-react";
import { api, errorText } from "../lib/api";
import type { AuditItem } from "../lib/types";
import { Button, Card, Empty, Spinner, Toast } from "../components/ui";

export default function Audit() {
  const [rows, setRows] = useState<AuditItem[]>([]);
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ size: "100" });
      if (action.trim()) params.set("action", action.trim());
      if (outcome) params.set("outcome", outcome);
      const data = await api.get<{ items: AuditItem[]; total: number }>(`/audit?${params.toString()}`);
      setRows(data.items);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setLoading(false);
    }
  }, [action, outcome]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-4">
      <Card title="سجل التدقيق" subtitle="كل إجراء — بما فيه المحاولات المرفوضة — مسجّل بشكل دائم" actions={<ScrollText size={16} className="text-cyan-300" />}>
        <div className="flex flex-wrap gap-2">
          <input className="flex-1" placeholder="فلترة بالإجراء (scan., auth., project., finding.)" value={action} onChange={(e) => setAction(e.target.value)} />
          <select value={outcome} onChange={(e) => setOutcome(e.target.value)}>
            <option value="">كل النتائج</option>
            <option value="success">success</option>
            <option value="failure">failure</option>
            <option value="denied">denied</option>
            <option value="error">error</option>
          </select>
          <Button variant="ghost" onClick={() => void load()}>
            <RefreshCw size={14} /> تحديث
          </Button>
        </div>
      </Card>

      <Card title={`السجلات (${rows.length})`}>
        {loading ? (
          <Spinner />
        ) : rows.length === 0 ? (
          <Empty title="لا سجلات مطابقة" />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-right text-xs">
              <thead className="text-[11px] text-muted">
                <tr className="border-b border-line">
                  <th className="px-2 py-2">الوقت</th>
                  <th className="px-2 py-2">المستخدم</th>
                  <th className="px-2 py-2">الإجراء</th>
                  <th className="px-2 py-2">المورد</th>
                  <th className="px-2 py-2">النتيجة</th>
                  <th className="px-2 py-2">IP</th>
                  <th className="px-2 py-2">التفاصيل</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id} className="border-b border-line/50">
                    <td className="whitespace-nowrap px-2 py-1.5 text-[10px] text-muted">{new Date(row.created_at).toLocaleString("ar")}</td>
                    <td className="px-2 py-1.5">{row.username}</td>
                    <td className="px-2 py-1.5 mono text-[10px] text-cyan-300">{row.action}</td>
                    <td className="px-2 py-1.5 text-[10px] text-muted">{row.resource_type || "—"}</td>
                    <td className="px-2 py-1.5">
                      <span className={row.outcome === "success" ? "text-emerald-300" : row.outcome === "denied" ? "text-rose-300" : "text-amber-300"}>
                        {row.outcome}
                      </span>
                    </td>
                    <td className="mono px-2 py-1.5 text-[10px] text-muted" dir="ltr">{row.ip || "—"}</td>
                    <td className="max-w-[260px] truncate px-2 py-1.5 mono text-[10px] text-muted">{JSON.stringify(row.detail)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
