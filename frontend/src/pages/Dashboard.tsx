import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Crosshair,
  Gauge,
  Radar,
  Server,
  ShieldAlert,
  Smartphone,
} from "lucide-react";
import { api, errorText } from "../lib/api";
import type { Overview } from "../lib/types";
import { Card, Empty, Progress, SeverityBadge, Spinner, Stat, StatusPill } from "../components/ui";

const MODULE_LABEL: Record<string, string> = {
  network: "شبكة",
  web: "ويب/API",
  firewall: "جدار حماية",
  connections: "اتصالات",
  wifi: "Wi-Fi",
  android_device: "جهاز أندرويد",
  android_apk: "APK",
  forensics_file: "فورنسك",
  malware_sample: "برمجية خبيثة",
};

function TrendChart({ data }: { data: Overview["trend"] }) {
  const width = 640;
  const height = 120;
  const max = Math.max(1, ...data.map((d) => d.findings));
  const step = data.length > 1 ? width / (data.length - 1) : width;
  const points = data.map((d, i) => `${i * step},${height - (d.findings / max) * (height - 14)}`).join(" ");
  const area = `0,${height} ${points} ${width},${height}`;

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-32 w-full" preserveAspectRatio="none">
      <defs>
        <linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.35" />
          <stop offset="100%" stopColor="#22d3ee" stopOpacity="0" />
        </linearGradient>
      </defs>
      {[0.25, 0.5, 0.75].map((f) => (
        <line key={f} x1="0" y1={height * f} x2={width} y2={height * f} stroke="#1c2b44" strokeDasharray="3 4" />
      ))}
      <polygon points={area} fill="url(#trendFill)" />
      <polyline points={points} fill="none" stroke="#22d3ee" strokeWidth="2" />
      {data.map((d, i) => (
        <circle key={d.date} cx={i * step} cy={height - (d.findings / max) * (height - 14)} r="2.5" fill="#05080f" stroke="#22d3ee" />
      ))}
    </svg>
  );
}

export default function Dashboard() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    async function load() {
      try {
        const overview = await api.get<Overview>("/dashboard/overview");
        if (alive) {
          setData(overview);
          setError("");
        }
      } catch (err) {
        if (alive) setError(errorText(err));
      }
    }
    void load();
    const timer = setInterval(load, 15000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  if (error) return <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm">{error}</div>;
  if (!data) return <Spinner label="جارٍ تحميل مؤشرات العمليات…" />;

  const total = Object.values(data.by_severity).reduce((a, b) => a + b, 0) || 1;

  return (
    <div className="space-y-5">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <Stat label="المشاريع النشطة" value={data.projects} icon={<Radar size={16} />} />
        <Stat label="الأصول المسجّلة" value={data.assets} icon={<Server size={16} />} hint={`${data.active_devices} جهاز أندرويد مصرّح`} />
        <Stat label="إجمالي النتائج" value={data.findings} icon={<ShieldAlert size={16} />} hint={`${data.open_findings} غير مُعالجة`} tone="warn" />
        <Stat
          label="نتائج حرجة"
          value={data.by_severity.critical ?? 0}
          icon={<AlertTriangle size={16} />}
          tone="danger"
          hint={`${data.by_severity.high ?? 0} عالية`}
        />
        <Stat label="مؤشر المخاطر" value={`${data.risk_score}`} icon={<Gauge size={16} />} tone="accent" hint="من 100" />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card
          title="اتجاه النتائج — 14 يوماً"
          subtitle={`${data.scans_24h} مهمة فحص خلال 24 ساعة`}
          className="xl:col-span-2"
          actions={<span className="mono text-[11px] text-muted">{data.trend.at(-1)?.date}</span>}
        >
          <TrendChart data={data.trend} />
          <div className="mt-2 flex items-center justify-between text-[11px] text-muted">
            <span>{data.trend[0]?.date}</span>
            <span className="flex items-center gap-3">
              <span className="flex items-center gap-1"><i className="h-2 w-2 rounded-full bg-cyan-400" /> كل النتائج</span>
              <span>الذروة: {Math.max(...data.trend.map((d) => d.findings))}</span>
            </span>
          </div>
        </Card>

        <Card title="توزيع الخطورة" subtitle="حسب النتائج المسجّلة">
          <div className="space-y-3">
            {(["critical", "high", "medium", "low", "info"] as const).map((severity) => {
              const value = data.by_severity[severity] ?? 0;
              const pct = Math.round((value / total) * 100);
              return (
                <div key={severity}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <SeverityBadge severity={severity} />
                    <span className="mono text-muted">
                      {value} · {pct}%
                    </span>
                  </div>
                  <Progress value={pct} tone={severity === "critical" ? "danger" : severity === "low" || severity === "info" ? "ok" : "accent"} />
                </div>
              );
            })}
          </div>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="آخر مهام الفحص" subtitle="تحديث تلقائي كل 15 ثانية" className="xl:col-span-2">
          {data.recent_scans.length === 0 ? (
            <Empty title="لا توجد مهام بعد" hint="ابدأ من صفحة اختبار الاختراق لتشغيل أول مهمة." icon={<Crosshair size={20} />} />
          ) : (
            <div className="divide-y divide-line/60">
              {data.recent_scans.map((scan) => (
                <Link key={scan.id} to={`/scans/${scan.id}`} className="flex items-center gap-3 py-2.5 hover:bg-white/[0.02]">
                  <div className="grid h-8 w-8 place-items-center rounded-md border border-line bg-panel2 text-cyan-300">
                    {scan.module.startsWith("android") ? <Smartphone size={14} /> : <Radar size={14} />}
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-xs font-medium text-slate-200">{scan.target}</div>
                    <div className="text-[11px] text-muted">
                      {MODULE_LABEL[scan.module] ?? scan.module} · {new Date(scan.created_at).toLocaleString("ar")}
                    </div>
                  </div>
                  <div className="w-28">
                    <Progress value={scan.progress} />
                  </div>
                  <StatusPill status={scan.status} />
                  <span className="mono w-8 text-left text-xs text-muted">{scan.findings}</span>
                </Link>
              ))}
            </div>
          )}
        </Card>

        <Card title="تنبيهات أمنية" subtitle="نتائج عالية الخطورة وغير مُعالجة" tone="danger">
          {data.alerts.length === 0 ? (
            <Empty title="لا توجد تنبيهات مفتوحة" hint="سيظهر هنا أي اكتشاف حرج أو عالٍ فور رصده." icon={<Activity size={20} />} />
          ) : (
            <ul className="space-y-2">
              {data.alerts.map((alert) => (
                <li key={alert.id} className="rounded-lg border border-line bg-panel2/60 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={alert.severity} />
                    <span className="text-[10px] text-muted">{new Date(alert.created_at).toLocaleTimeString("ar")}</span>
                  </div>
                  <div className="mt-1 text-xs font-medium text-slate-200">{alert.title}</div>
                  <div className="mt-0.5 line-clamp-2 text-[11px] text-muted">{alert.message}</div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="استخدام الوحدات" subtitle="عدد المهام لكل محرك">
        <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
          {Object.entries(data.module_usage).length === 0 ? (
            <div className="col-span-full text-xs text-muted">لا توجد بيانات بعد.</div>
          ) : (
            Object.entries(data.module_usage).map(([module, count]) => (
              <div key={module} className="rounded-lg border border-line bg-panel2/50 p-2.5">
                <div className="text-[11px] text-muted">{MODULE_LABEL[module] ?? module}</div>
                <div className="mono text-lg font-semibold text-cyan-300">{count}</div>
              </div>
            ))
          )}
        </div>
      </Card>
    </div>
  );
}
