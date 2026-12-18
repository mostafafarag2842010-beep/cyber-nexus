import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useState } from "react";
import {
  Activity,
  BadgeAlert,
  Building2,
  Bug,
  ChevronLeft,
  Crosshair,
  Database,
  FileText,
  Fingerprint,
  Globe,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  ScrollText,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  X,
} from "lucide-react";
import { useAuth } from "../lib/auth";

const NAV = [
  { to: "/dashboard", label: "لوحة التحكم", icon: LayoutDashboard },
  { to: "/pentest", label: "اختبار الاختراق", icon: Crosshair },
  { to: "/findings", label: "النتائج", icon: ShieldAlert },
  { to: "/network", label: "أدوات الشبكة", icon: Network },
  { to: "/web", label: "ويب و API", icon: Globe },
  { to: "/android", label: "أمن أندرويد", icon: Smartphone },
  { to: "/forensics", label: "الفورنسك والأدلة", icon: Fingerprint },
  { to: "/malware", label: "البرمجيات الخبيثة", icon: Bug },
  { to: "/vulns", label: "استخبارات الثغرات", icon: BadgeAlert },
  { to: "/test-data", label: "بيانات الاختبار", icon: Database },
  { to: "/tenants", label: "العملاء والمشاريع", icon: Building2 },
  { to: "/reports", label: "التقارير", icon: FileText },
  { to: "/audit", label: "سجل التدقيق", icon: ScrollText },
  { to: "/settings", label: "الإعدادات", icon: SettingsIcon },
];

const TITLES: Record<string, string> = {
  "/dashboard": "مركز العمليات الأمنية",
  "/pentest": "محرك اختبار الاختراق",
  "/findings": "إدارة النتائج والمعالجة",
  "/network": "تقييم أمن الشبكة",
  "/web": "أمن تطبيقات الويب و API",
  "/android": "تقييم أمن أندرويد",
  "/forensics": "التحليل الجنائي الرقمي",
  "/malware": "تحليل البرمجيات الخبيثة",
  "/vulns": "استخبارات الثغرات",
  "/test-data": "مولّد بيانات الاختبار",
  "/tenants": "إدارة العملاء والمشاريع",
  "/reports": "مركز التقارير",
  "/audit": "سجل التدقيق",
  "/settings": "إعدادات المنصة",
};

export default function Layout() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [open, setOpen] = useState(false);

  const title = TITLES[location.pathname] ?? "CYBER NEXUS ENTERPRISE";

  return (
    <div className="flex min-h-screen">
      <aside
        className={`fixed inset-y-0 right-0 z-30 w-64 transform border-l border-line bg-panel/95 backdrop-blur transition-transform lg:static lg:translate-x-0 ${
          open ? "translate-x-0" : "translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center gap-2 border-b border-line px-4">
          <div className="grid h-9 w-9 place-items-center rounded-lg border border-cyan-400/40 bg-cyan-500/10">
            <ShieldCheck size={18} className="text-cyan-300" />
          </div>
          <div className="leading-tight">
            <div className="text-[13px] font-bold tracking-wide text-slate-100">CYBER NEXUS</div>
            <div className="text-[10px] uppercase tracking-[0.2em] text-cyan-400/80">Enterprise</div>
          </div>
          <button className="mr-auto text-muted lg:hidden" onClick={() => setOpen(false)}>
            <X size={18} />
          </button>
        </div>

        <nav className="flex flex-col gap-0.5 p-2">
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              onClick={() => setOpen(false)}
              className={({ isActive }) =>
                `group flex items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] transition-colors ${
                  isActive
                    ? "bg-cyan-500/10 text-cyan-200 ring-1 ring-inset ring-cyan-500/25"
                    : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-200"
                }`
              }
            >
              <Icon size={16} className="shrink-0" />
              <span>{label}</span>
              <ChevronLeft size={13} className="mr-auto opacity-0 group-hover:opacity-40" />
            </NavLink>
          ))}
        </nav>

        <div className="absolute bottom-0 w-full border-t border-line p-3">
          <div className="flex items-center gap-2">
            <div className="grid h-8 w-8 place-items-center rounded-full border border-line bg-panel2 text-xs font-bold text-cyan-300">
              {(user?.full_name || user?.username || "?").slice(0, 2).toUpperCase()}
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-xs font-medium text-slate-200">{user?.full_name || user?.username}</div>
              <div className="text-[10px] uppercase tracking-wide text-muted">{user?.role}</div>
            </div>
            <button onClick={logout} className="text-muted hover:text-rose-300" title="تسجيل الخروج">
              <LogOut size={15} />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-line bg-ink/80 px-4 backdrop-blur">
          <button className="text-muted lg:hidden" onClick={() => setOpen(true)}>
            <Menu size={20} />
          </button>
          <div>
            <h1 className="text-sm font-semibold text-slate-100">{title}</h1>
            <p className="text-[11px] text-muted">منصة أمن سيبراني مؤسسية · فحص مصرّح به فقط</p>
          </div>
          <div className="mr-auto flex items-center gap-3 text-[11px]">
            <span className="flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-emerald-300">
              <Activity size={12} /> النظام يعمل
            </span>
            <span className="hidden rounded-md border border-line px-2 py-1 text-muted sm:block">v1.0.0</span>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6">
          <Outlet />
        </main>

        <footer className="border-t border-line px-4 py-3 text-[11px] text-muted">
          CYBER NEXUS ENTERPRISE · كل عملية فحص مسجّلة في سجل التدقيق ومقيّدة بالنطاق المصرّح به.
        </footer>
      </div>
    </div>
  );
}
