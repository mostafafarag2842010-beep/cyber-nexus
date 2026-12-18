import { useEffect, useState } from "react";
import { KeyRound, Lock, ShieldCheck, Trash2 } from "lucide-react";
import { api, errorText } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Button, Card, Field, KeyValue, Modal, Toast } from "../components/ui";

interface ApiKeyRow {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  revoked: boolean;
  created_at: string;
  last_used_at?: string | null;
}

interface PlatformInfo {
  name: string;
  version: string;
  environment: string;
  capabilities: Record<string, boolean>;
  scope_enforcement: boolean;
  modules: string[];
}

export default function Settings() {
  const { user, refresh } = useAuth();
  const [info, setInfo] = useState<PlatformInfo | null>(null);
  const [keys, setKeys] = useState<ApiKeyRow[]>([]);
  const [keyName, setKeyName] = useState("");
  const [newKey, setNewKey] = useState("");
  const [mfaSetup, setMfaSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [otp, setOtp] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ msg: string; tone: "ok" | "error" } | null>(null);

  useEffect(() => {
    api.get<PlatformInfo>("/info").then(setInfo).catch(() => undefined);
    api
      .get<ApiKeyRow[]>("/auth/api-keys")
      .then(setKeys)
      .catch(() => undefined);
  }, []);

  async function loadKeys() {
    try {
      setKeys(await api.get<ApiKeyRow[]>("/auth/api-keys"));
    } catch {
      /* ignore */
    }
  }

  async function startMfa() {
    try {
      const data = await api.post<{ secret: string; qr: string }>("/auth/mfa/setup");
      setMfaSetup(data);
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  async function enableMfa() {
    setBusy(true);
    try {
      await api.post("/auth/mfa/enable", { code: otp.trim() });
      setMfaSetup(null);
      setOtp("");
      setToast({ msg: "تم تفعيل المصادقة الثنائية", tone: "ok" });
      await refresh();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function createKey() {
    setBusy(true);
    try {
      const data = await api.post<{ api_key: string }>("/auth/api-keys", { name: keyName || "default", scopes: [] });
      setNewKey(data.api_key);
      setKeyName("");
      await loadKeys();
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: string) {
    try {
      await api.del(`/auth/api-keys/${id}`);
      await loadKeys();
      setToast({ msg: "تم إلغاء المفتاح", tone: "ok" });
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    }
  }

  async function changePassword() {
    setBusy(true);
    try {
      await api.post("/auth/change-password", { current_password: currentPassword, new_password: newPassword });
      setCurrentPassword("");
      setNewPassword("");
      setToast({ msg: "تم تحديث كلمة المرور", tone: "ok" });
    } catch (err) {
      setToast({ msg: errorText(err), tone: "error" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card title="الحساب" subtitle={user?.email} actions={<ShieldCheck size={16} className="text-cyan-300" />}>
        <KeyValue
          rows={[
            ["المستخدم", user?.username ?? "—"],
            ["الدور", user?.role ?? "—"],
            ["MFA", user?.mfa_enabled ? "مفعّل" : "غير مفعّل"],
            ["آخر دخول", user?.last_login_at ? new Date(user.last_login_at).toLocaleString("ar") : "—"],
          ]}
        />

        <div className="mt-4 border-t border-line pt-3">
          <h3 className="mb-2 text-xs font-medium text-slate-200">المصادقة الثنائية (TOTP)</h3>
          {user?.mfa_enabled ? (
            <p className="text-[11px] text-emerald-300">مفعّلة — يُطلب الرمز عند كل تسجيل دخول.</p>
          ) : mfaSetup ? (
            <div className="space-y-2">
              <img src={mfaSetup.qr} alt="MFA QR" className="mx-auto h-40 w-40 rounded-lg border border-line bg-white p-1" />
              <p className="mono break-all text-center text-[10px] text-muted">{mfaSetup.secret}</p>
              <Field label="أدخل الرمز من التطبيق">
                <input className="w-full mono tracking-[0.3em]" value={otp} onChange={(e) => setOtp(e.target.value)} maxLength={6} />
              </Field>
              <Button onClick={enableMfa} loading={busy} className="w-full">تفعيل</Button>
            </div>
          ) : (
            <Button variant="ghost" onClick={startMfa}>
              <KeyRound size={14} /> إعداد MFA
            </Button>
          )}
        </div>

        <div className="mt-4 border-t border-line pt-3">
          <h3 className="mb-2 text-xs font-medium text-slate-200">تغيير كلمة المرور</h3>
          <div className="space-y-2">
            <input className="w-full" type="password" placeholder="كلمة المرور الحالية" value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} />
            <input className="w-full" type="password" placeholder="كلمة المرور الجديدة (12+ مع رمز)" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
            <Button variant="subtle" onClick={changePassword} loading={busy} disabled={!currentPassword || !newPassword}>
              <Lock size={14} /> تحديث
            </Button>
          </div>
        </div>
      </Card>

      <Card title="مفاتيح API" subtitle="للتكامل مع CI/CD وأدوات الفحص الآلي" actions={<KeyRound size={16} className="text-cyan-300" />}>
        <div className="flex gap-2">
          <input className="flex-1" placeholder="اسم المفتاح (مثال: ci-pipeline)" value={keyName} onChange={(e) => setKeyName(e.target.value)} />
          <Button onClick={createKey} loading={busy}>إنشاء</Button>
        </div>

        <div className="mt-3 space-y-1.5">
          {keys.length === 0 ? (
            <p className="text-xs text-muted">لا مفاتيح.</p>
          ) : (
            keys.map((key) => (
              <div key={key.id} className="flex items-center justify-between gap-2 rounded-lg border border-line px-2.5 py-2">
                <div className="min-w-0">
                  <div className="truncate text-xs text-slate-200">{key.name}</div>
                  <div className="mono text-[10px] text-muted">
                    {key.prefix}… · {key.revoked ? "ملغي" : key.last_used_at ? `آخر استخدام ${new Date(key.last_used_at).toLocaleDateString("ar")}` : "لم يُستخدم"}
                  </div>
                </div>
                {!key.revoked && (
                  <button onClick={() => void revoke(key.id)} className="text-muted hover:text-rose-300">
                    <Trash2 size={14} />
                  </button>
                )}
              </div>
            ))
          )}
        </div>

        <div className="mt-4 border-t border-line pt-3">
          <h3 className="mb-2 text-[11px] uppercase tracking-wide text-muted">قدرات المنصة</h3>
          {info ? (
            <div className="grid grid-cols-2 gap-1.5 text-[11px]">
              {Object.entries(info.capabilities).map(([key, value]) => (
                <div key={key} className="flex items-center justify-between rounded border border-line px-2 py-1">
                  <span className="mono text-muted">{key}</span>
                  <span className={value ? "text-emerald-300" : "text-slate-500"}>{value ? "متاح" : "غير متاح"}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-muted">جارٍ التحميل…</p>
          )}
        </div>
      </Card>

      {newKey && (
        <Modal title="مفتاح API الجديد (يُعرض مرة واحدة)" onClose={() => setNewKey("")}>
          <p className="mb-2 text-xs text-amber-200">انسخ المفتاح الآن — لن يُعرض مرة أخرى.</p>
          <pre className="mono break-all rounded-lg border border-line bg-black/50 p-3 text-[11px] text-cyan-200" dir="ltr">{newKey}</pre>
        </Modal>
      )}

      {toast && <Toast message={toast.msg} tone={toast.tone} onClose={() => setToast(null)} />}
    </div>
  );
}
