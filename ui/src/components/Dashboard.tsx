import { useEffect, useState } from "react";
import { ArrowDown, ArrowUp, Loader2, Lock } from "lucide-react";

import { api, errorText, formatBytes, formatDuration, formatSpeed } from "../api";
import type { ConnectionKind, ProxyProfile, StatusSnapshot } from "../types";

interface Props {
  status: StatusSnapshot | null;
  /** The server this screen acts on: the connected one, or the chosen one. */
  profile: ProxyProfile | null;
  onError: (message: string) => void;
  onProfilesTab: () => void;
}

export default function Dashboard({ status, profile, onError, onProfilesTab }: Props) {
  const [busy, setBusy] = useState(false);
  // Re-render once a second so the connection timer counts up; the status
  // itself arrives on its own schedule from the poll in App.
  const [, setTick] = useState(0);
  useEffect(() => {
    const timer = window.setInterval(() => setTick((n) => n + 1), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const kind: ConnectionKind = status?.state.kind ?? "disconnected";
  const connected = kind === "connected";
  const working = kind === "connecting" || kind === "disconnecting" || kind === "reconnecting";

  const toggle = async () => {
    if (!profile) {
      onProfilesTab();
      return;
    }
    setBusy(true);
    try {
      if (connected || working) {
        await api.disconnect();
      } else {
        await api.connect(profile.id);
      }
    } catch (e) {
      onError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      {status?.update_available && (
        <p className="card px-4 py-2.5 text-[12px] text-ink-muted">
          Скачана версия {status.update_available}. Она установится сама, когда туннель
          будет выключен.
        </p>
      )}
      <section className="card px-5 py-6 text-center">
        <p className="text-[11px] uppercase tracking-[0.14em] text-ink-faint">
          Состояние подключения
        </p>
        <h1 className="mt-1.5 text-[28px] font-semibold leading-tight text-ink-bright">
          {statusHeadline(kind)}
        </h1>

        <StatusRing kind={kind} />

        <p
          className="mt-4 font-mono text-[19px] font-medium text-ink-bright"
          data-selectable
        >
          {connected ? status?.public_ip ?? profile?.host ?? "—" : "—"}
        </p>
        <p className="mt-1 text-[12px] text-ink-muted">
          {profile
            ? connected
              ? `Внешний адрес · ${profile.name}`
              : `${profile.name} · ${profile.host}:${profile.port}`
            : "Сервер не добавлен"}
        </p>

        <button
          type="button"
          onClick={toggle}
          disabled={busy}
          className={`mt-5 w-full max-w-[220px] rounded-xl px-6 py-3 text-[14px] font-medium
            transition-colors disabled:opacity-60 ${
              connected || working
                ? "border border-surface-border text-ink-normal hover:bg-surface-hover"
                : "bg-accent text-white hover:bg-accent/90"
            }`}
        >
          {busy ? (
            <span className="inline-flex items-center gap-2">
              <Loader2 size={15} className="animate-spin" aria-hidden />
              Подождите
            </span>
          ) : !profile ? (
            "Добавить сервер"
          ) : connected || working ? (
            "Отключиться"
          ) : (
            "Подключиться"
          )}
        </button>

        {status?.last_error && kind !== "connected" && (
          <p
            className="mt-3 text-[12px] leading-relaxed text-state-bad"
            data-selectable
          >
            {status.last_error}
          </p>
        )}
      </section>

      <div className="grid grid-cols-2 gap-3">
        <SpeedCard
          label="Приём"
          Icon={ArrowDown}
          speed={status?.stats.downlink_bps ?? 0}
          total={status?.stats.downlink_bytes ?? 0}
        />
        <SpeedCard
          label="Передача"
          Icon={ArrowUp}
          speed={status?.stats.uplink_bps ?? 0}
          total={status?.stats.uplink_bytes ?? 0}
        />
      </div>

      <section className="card">
        <div className="flex items-center justify-between border-b border-surface-border px-4 py-3">
          <span className="flex items-center gap-2 text-[13px] font-medium text-ink-bright">
            <Lock
              size={15}
              className={status?.lockdown_active ? "text-state-ok" : "text-ink-faint"}
              aria-hidden
            />
            Блокировка трафика
          </span>
          <span
            className={`text-[12px] font-medium ${
              status?.lockdown_active ? "text-state-ok" : "text-ink-faint"
            }`}
          >
            {status?.lockdown_active ? "Активна" : "Выключена"}
          </span>
        </div>

        <dl className="divide-y divide-surface-border/70">
          <Row
            label="Строгий режим"
            value={status?.strict_kill_switch ? "Включён" : "Выключен"}
            good={status?.strict_kill_switch ?? false}
          />
          <Row
            label="Защита DNS"
            value={status?.dns_protected ? "Активна" : "Выключена"}
            good={status?.dns_protected ?? false}
          />
          <Row
            label="IPv6"
            value={status?.ipv6_blocked ? "Заблокирован" : "В туннель"}
            good={status?.ipv6_blocked ?? false}
          />
          <Row
            label="Туннель"
            value={status?.tunnel_up ? "Поднят" : "Нет"}
            good={status?.tunnel_up ?? false}
          />
          <Row
            label="Время соединения"
            value={formatDuration(status?.stats.connected_since_ms ?? null)}
            neutral
          />
          <Row
            label="Правил в системе"
            value={String(status?.lockdown_filter_count ?? 0)}
            neutral
          />
        </dl>
      </section>
    </div>
  );
}

function statusHeadline(kind: ConnectionKind): string {
  switch (kind) {
    case "connected":
      return "Подключено";
    case "connecting":
      return "Подключение";
    case "reconnecting":
      return "Восстановление";
    case "disconnecting":
      return "Отключение";
    case "failed":
      return "Не удалось";
    default:
      return "Отключено";
  }
}

/** The ring around the shield. Colour carries the state; the pulse marks
 *  work in progress, because a frozen spinner is worse than none. */
function StatusRing({ kind }: { kind: ConnectionKind }) {
  const tone =
    kind === "connected"
      ? "border-accent/70 text-accent"
      : kind === "failed"
        ? "border-state-bad/60 text-state-bad"
        : kind === "disconnected"
          ? "border-surface-border text-ink-faint"
          : "border-state-warn/60 text-state-warn";

  const busy = kind === "connecting" || kind === "reconnecting" || kind === "disconnecting";

  return (
    <div className="relative mx-auto mt-5 flex h-[120px] w-[120px] items-center justify-center">
      {busy && (
        <span
          className={`absolute inset-0 animate-ping rounded-full border ${tone} opacity-25`}
          aria-hidden
        />
      )}
      {kind === "connected" && (
        <span
          className="absolute inset-0 rounded-full bg-accent/10 blur-xl"
          aria-hidden
        />
      )}
      <div
        className={`relative flex h-[104px] w-[104px] items-center justify-center rounded-full border-2 ${tone} transition-colors duration-300`}
      >
        <svg width="40" height="40" viewBox="0 0 24 24" fill="none" aria-hidden>
          <path
            d="M12 2.5 4.5 5.5v6c0 4.6 3.1 8.8 7.5 10 4.4-1.2 7.5-5.4 7.5-10v-6L12 2.5Z"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          {kind === "connected" && (
            <path
              d="m8.8 11.8 2.2 2.2 4.2-4.2"
              stroke="currentColor"
              strokeWidth="1.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          )}
        </svg>
      </div>
    </div>
  );
}

function SpeedCard({
  label,
  Icon,
  speed,
  total,
}: {
  label: string;
  Icon: typeof ArrowDown;
  speed: number;
  total: number;
}) {
  return (
    <section className="card px-4 py-3">
      <p className="flex items-center gap-1.5 text-[11px] text-ink-muted">
        <Icon size={13} aria-hidden />
        {label}
      </p>
      <p className="mt-1.5 text-[19px] font-semibold tabular-nums text-ink-bright">
        {formatSpeed(speed)}
      </p>
      <p className="mt-0.5 text-[11px] text-ink-faint">всего {formatBytes(total)}</p>
    </section>
  );
}

function Row({
  label,
  value,
  good,
  neutral,
}: {
  label: string;
  value: string;
  good?: boolean;
  neutral?: boolean;
}) {
  return (
    <div className="flex items-center justify-between px-4 py-2.5">
      <dt className="row-label">{label}</dt>
      <dd
        className={`text-[12px] font-medium tabular-nums ${
          neutral ? "text-ink-normal" : good ? "text-state-ok" : "text-ink-faint"
        }`}
      >
        {value}
      </dd>
    </div>
  );
}
