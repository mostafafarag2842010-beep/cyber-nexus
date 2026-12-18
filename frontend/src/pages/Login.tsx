import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { KeyRound, Lock, ShieldCheck, User2 } from "lucide-react";
import { useAuth } from "../lib/auth";
import { errorText } from "../lib/api";
import { Button } from "../components/ui";

export default function Login() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [useOtp, setUseOtp] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await login(username.trim(), password, useOtp ? otp.trim() : undefined);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid min-h-screen lg:grid-cols-2">
      <div className="relative hidden flex-col justify-between overflow-hidden border-l border-line p-10 lg:flex">
        <div className="pointer-events-none absolute inset-0 opacity-[0.07]"
             style={{
               backgroundImage:
                 "linear-gradient(#22d3ee 1px, transparent 1px), linear-gradient(90deg, #22d3ee 1px, transparent 1px)",
               backgroundSize: "42px 42px",
             }}
        />
        <div className="relative">
          <div className="flex items-center gap-3">
            <div className="grid h-11 w-11 place-items-center rounded-xl border border-cyan-400/40 bg-cyan-500/10">
              <ShieldCheck className="text-cyan-300" size={22} />
            </div>
            <div>
              <div className="text-lg font-bold tracking-wide">CYBER NEXUS</div>
              <div className="text-[11px] uppercase tracking-[0.3em] text-cyan-400/80">Enterprise Platform</div>
            </div>
          </div>

          <h1 className="mt-14 max-w-md text-3xl font-bold leading-snug text-slate-100">
            منصة أمن سيبراني متكاملة
            <span className="block text-cyan-300">للفحص والتحليل والاستجابة</span>
          </h1>
          <p className="mt-4 max-w-md text-sm leading-relaxed text-muted">
            اختبار اختراق مقيّد بالنطاق، تقييم أندرويد، تحليل جنائي، تحليل برمجيات خبيثة، إدارة ثغرات وتقارير جاهزة
            للتسليم — مع سجل تدقيق غير قابل للتعديل.
          </p>

          <ul className="mt-8 space-y-2.5 text-sm text-slate-300">
            {[
              "فرض نطاق التفويض قبل أي حزمة فحص",
              "محركات فحص حقيقية (Nmap / TLS / HTTP / ADB / APK)",
              "RBAC + MFA + تشفير الحقول الحساسة",
              "تقارير PDF/HTML/CSV/JSON بمستوى تنفيذي وفني",
            ].map((item) => (
              <li key={item} className="flex items-center gap-2">
                <span className="h-1.5 w-1.5 rounded-full bg-cyan-400" />
                {item}
              </li>
            ))}
          </ul>
        </div>

        <div className="relative flex items-center gap-2 text-[11px] text-muted">
          <Lock size={12} /> جلسة مشفّرة · وصول مسجّل · بيانات بلا محتوى حقيقي
        </div>
      </div>

      <div className="flex items-center justify-center p-6">
        <div className="w-full max-w-sm">
          <div className="mb-6 lg:hidden">
            <div className="text-lg font-bold">CYBER NEXUS</div>
            <div className="text-[11px] uppercase tracking-widest text-cyan-400/80">Enterprise</div>
          </div>

          <h2 className="text-xl font-bold text-slate-100">تسجيل الدخول</h2>
          <p className="mt-1 text-xs text-muted">الدخول مخصص للفريق المصرّح له فقط.</p>

          <form className="mt-6 space-y-4" onSubmit={submit}>
            <div>
              <label>اسم المستخدم أو البريد</label>
              <div className="relative">
                <User2 size={15} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-muted" />
                <input
                  className="w-full pr-9"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  required
                  placeholder="admin"
                />
              </div>
            </div>

            <div>
              <label>كلمة المرور</label>
              <div className="relative">
                <Lock size={15} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-muted" />
                <input
                  className="w-full pr-9"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                  placeholder="••••••••••••"
                />
              </div>
            </div>

            {useOtp ? (
              <div>
                <label>رمز المصادقة الثنائية (TOTP)</label>
                <div className="relative">
                  <KeyRound size={15} className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 text-muted" />
                  <input
                    className="w-full pr-9 mono tracking-[0.3em]"
                    value={otp}
                    onChange={(e) => setOtp(e.target.value)}
                    inputMode="numeric"
                    maxLength={6}
                    placeholder="000000"
                  />
                </div>
              </div>
            ) : (
              <button type="button" className="text-[11px] text-cyan-300/80 hover:text-cyan-200" onClick={() => setUseOtp(true)}>
                لدي رمز مصادقة ثنائية
              </button>
            )}

            {error && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {error}
              </div>
            )}

            <Button type="submit" loading={busy} className="w-full">
              دخول آمن
            </Button>
          </form>

          <p className="mt-6 text-[11px] leading-relaxed text-muted">
            بالدخول أنت تقرّ بأنك مخوّل لاستخدام المنصة، وأن كل فحص يُنفَّذ ضمن نطاق موثّق بموافقة العميل.
          </p>
        </div>
      </div>
    </div>
  );
}
