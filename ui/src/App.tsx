import { useCallback, useEffect, useState } from "react";
import { Activity, Home, Server, Settings as SettingsIcon, ShieldAlert } from "lucide-react";

import { api, errorText } from "./api";
import Dashboard from "./components/Dashboard";
import Diagnostics from "./components/Diagnostics";
import Profiles, { chooseProfile } from "./components/Profiles";
import SettingsView from "./components/SettingsView";
import type {
  ProxyProfile,
  ServiceInfo,
  Settings,
  StatusSnapshot,
} from "./types";

type Tab = "dashboard" | "profiles" | "diagnostics" | "settings";

const TABS: { id: Tab; label: string; Icon: typeof Home }[] = [
  { id: "dashboard", label: "Главная", Icon: Home },
  { id: "profiles", label: "Серверы", Icon: Server },
  { id: "diagnostics", label: "Проверка", Icon: Activity },
  { id: "settings", label: "Настройки", Icon: SettingsIcon },
];

/** How often the dashboard refreshes. The service holds the truth; this is
 *  just how often we ask for it. One second is frequent enough for a speed
 *  readout and cheap enough to leave running. */
const POLL_MS = 1000;

export default function App() {
  const [tab, setTab] = useState<Tab>("dashboard");
  const [service, setService] = useState<ServiceInfo | null>(null);
  const [status, setStatus] = useState<StatusSnapshot | null>(null);
  const [profiles, setProfiles] = useState<ProxyProfile[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshProfiles = useCallback(async () => {
    try {
      setProfiles(await api.listProfiles());
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  /// Remembers which server the next connection should use.
  const selectProfile = useCallback(
    async (id: string) => {
      if (!settings) return;
      const next = { ...settings, active_profile: id };
      setSettings(next);
      try {
        setSettings(await api.saveSettings(next));
      } catch (e) {
        setError(errorText(e));
      }
    },
    [settings],
  );

  const refreshSettings = useCallback(async () => {
    try {
      setSettings(await api.getSettings());
    } catch (e) {
      setError(errorText(e));
    }
  }, []);

  // Poll the service. A failure here is not an error to shout about: the
  // service may simply be restarting, and the banner already says so.
  useEffect(() => {
    let alive = true;

    const tick = async () => {
      try {
        const snapshot = await api.status();
        if (!alive) return;
        setStatus(snapshot);
        setService((previous) =>
          previous?.available ? previous : { ...(previous ?? emptyService()), available: true },
        );
      } catch (e) {
        if (!alive) return;
        setStatus(null);
        setService({ ...emptyService(), available: false, error: errorText(e) });
      }
    };

    void (async () => {
      setService(await api.serviceInfo().catch(() => ({ ...emptyService(), available: false })));
      await tick();
      await refreshProfiles();
      await refreshSettings();
    })();

    const timer = window.setInterval(tick, POLL_MS);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [refreshProfiles, refreshSettings]);

  const serviceDown = service !== null && !service.available;

  return (
    <div className="flex h-full flex-col bg-surface-base">
      <Header status={status} />

      {serviceDown && <ServiceBanner message={service?.error ?? null} />}
      {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

      <main className="flex-1 overflow-y-auto px-4 pb-4">
        {tab === "dashboard" && (
          <Dashboard
            status={status}
            profile={chooseProfile(profiles, settings, status?.active_profile?.id ?? null)}
            onError={setError}
            onProfilesTab={() => setTab("profiles")}
          />
        )}
        {tab === "profiles" && (
          <Profiles
            profiles={profiles}
            activeId={status?.active_profile?.id ?? null}
            selectedId={settings?.active_profile ?? null}
            onChanged={setProfiles}
            onSelect={selectProfile}
            onError={setError}
          />
        )}
        {tab === "diagnostics" && <Diagnostics service={service} onError={setError} />}
        {tab === "settings" && (
          <SettingsView
            settings={settings}
            status={status}
            onChanged={setSettings}
            onError={setError}
          />
        )}
      </main>

      <nav className="flex shrink-0 items-stretch border-t border-surface-border bg-surface-raised">
        {TABS.map(({ id, label, Icon }) => {
          const active = tab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              aria-current={active ? "page" : undefined}
              className={`flex flex-1 flex-col items-center gap-1 py-2.5 text-[11px] transition-colors ${
                active ? "text-accent" : "text-ink-faint hover:text-ink-muted"
              }`}
            >
              <Icon size={18} strokeWidth={active ? 2.2 : 1.8} aria-hidden />
              {label}
            </button>
          );
        })}
      </nav>
    </div>
  );
}

function emptyService(): ServiceInfo {
  return { available: false, service_version: null, engine_version: null, error: null };
}

function Header({ status }: { status: StatusSnapshot | null }) {
  const protectedNow = status?.lockdown_active ?? false;

  return (
    <header className="flex shrink-0 items-center justify-between px-4 py-3">
      <div className="flex items-center gap-2.5">
        <ShieldMark active={protectedNow} />
        <span className="text-[15px] font-semibold text-ink-bright">proxyapp</span>
      </div>
      <span
        className={`rounded-full px-2.5 py-1 text-[11px] font-medium ${
          protectedNow
            ? "bg-state-ok/10 text-state-ok"
            : "bg-surface-card text-ink-faint"
        }`}
      >
        {protectedNow ? "Защищено" : "Без защиты"}
      </span>
    </header>
  );
}

function ShieldMark({ active }: { active: boolean }) {
  return (
    <span
      className={`flex h-7 w-7 items-center justify-center rounded-lg ${
        active ? "bg-accent/15 text-accent" : "bg-surface-card text-ink-faint"
      }`}
    >
      <svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden>
        <path
          d="M12 2.5 4.5 5.5v6c0 4.6 3.1 8.8 7.5 10 4.4-1.2 7.5-5.4 7.5-10v-6L12 2.5Z"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
        <path
          d="m8.8 11.8 2.2 2.2 4.2-4.2"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </span>
  );
}

function ServiceBanner({ message }: { message: string | null }) {
  return (
    <div className="mx-4 mb-3 flex gap-2.5 rounded-xl border border-state-warn/30 bg-state-warn/10 px-3 py-2.5">
      <ShieldAlert size={16} className="mt-0.5 shrink-0 text-state-warn" aria-hidden />
      <div className="text-[12px] leading-relaxed text-ink-normal" data-selectable>
        <p className="font-medium text-state-warn">Служба не отвечает</p>
        <p className="mt-0.5">
          {message ?? "Без неё нельзя ни подключиться, ни снять блокировку."}
        </p>
      </div>
    </div>
  );
}

function ErrorBanner({ message, onDismiss }: { message: string; onDismiss: () => void }) {
  return (
    <div className="mx-4 mb-3 flex items-start gap-2.5 rounded-xl border border-state-bad/30 bg-state-bad/10 px-3 py-2.5">
      <p className="flex-1 text-[12px] leading-relaxed text-ink-normal" data-selectable>
        {message}
      </p>
      <button
        type="button"
        onClick={onDismiss}
        className="shrink-0 text-[11px] text-ink-faint hover:text-ink-normal"
      >
        Скрыть
      </button>
    </div>
  );
}
