import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, CircleHelp, Loader2, RefreshCw, XCircle } from "lucide-react";

import { api, errorText } from "../api";
import type { CheckStatus, DiagnosticsReport, ServiceInfo } from "../types";

interface Props {
  service: ServiceInfo | null;
  onError: (message: string) => void;
}

export default function Diagnostics({ service, onError }: Props) {
  const [report, setReport] = useState<DiagnosticsReport | null>(null);
  const [running, setRunning] = useState(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [showLogs, setShowLogs] = useState(false);
  const [unlocking, setUnlocking] = useState(false);
  const [confirmUnlock, setConfirmUnlock] = useState(false);

  const run = useCallback(async () => {
    setRunning(true);
    try {
      setReport(await api.diagnostics());
    } catch (e) {
      onError(errorText(e));
    } finally {
      setRunning(false);
    }
  }, [onError]);

  // Run once on arrival: a diagnostics page that shows nothing until a button
  // is pressed wastes the one moment the person actually wants an answer.
  useEffect(() => {
    void run();
  }, [run]);

  const loadLogs = async () => {
    try {
      setLogs(await api.logs(200));
      setShowLogs(true);
    } catch (e) {
      onError(errorText(e));
    }
  };

  const unlock = async () => {
    setUnlocking(true);
    try {
      await api.releaseLockdown();
      setConfirmUnlock(false);
      await run();
    } catch (e) {
      onError(errorText(e));
    } finally {
      setUnlocking(false);
    }
  };

  const failures = report?.checks.filter(([, r]) => r.status === "fail").length ?? 0;
  const allClear =
    report !== null && report.checks.length > 0 && report.checks.every(([, r]) => r.status === "pass");

  return (
    <div className="space-y-3">
      <section className="card px-4 py-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <p className="text-[14px] font-medium text-ink-bright">
              {report === null
                ? "Проверка…"
                : allClear
                  ? "Всё в порядке"
                  : failures > 0
                    ? `Проблем: ${failures}`
                    : "Есть замечания"}
            </p>
            <p className="mt-1 text-[11px] text-ink-faint">
              {report
                ? `Проверено в ${new Date(report.generated_at_ms).toLocaleTimeString("ru-RU")}`
                : "Опрашиваю службу"}
            </p>
          </div>
          <button
            type="button"
            onClick={run}
            disabled={running}
            className="btn-ghost px-3 py-1.5"
          >
            {running ? (
              <Loader2 size={14} className="animate-spin" aria-hidden />
            ) : (
              <RefreshCw size={14} aria-hidden />
            )}
            Ещё раз
          </button>
        </div>
      </section>

      {report && (
        <section className="card divide-y divide-surface-border/70">
          {report.checks.map(([name, result]) => (
            <div key={name} className="flex items-start gap-3 px-4 py-3">
              <StatusIcon status={result.status} />
              <div className="min-w-0 flex-1">
                <p className="text-[13px] font-medium text-ink-bright">{name}</p>
                <p
                  className="mt-0.5 text-[12px] leading-relaxed text-ink-muted"
                  data-selectable
                >
                  {result.detail}
                </p>
              </div>
            </div>
          ))}
        </section>
      )}

      <section className="card px-4 py-3">
        <p className="text-[12px] text-ink-muted">
          Служба {service?.service_version ?? "—"} · ядро {service?.engine_version ?? "—"}
        </p>
      </section>

      <section className="card px-4 py-4">
        <p className="text-[13px] font-medium text-ink-bright">Журнал службы</p>
        <p className="mt-1 text-[11px] leading-relaxed text-ink-faint">
          Паролей в нём нет: они не попадают в журнал по устройству программы.
        </p>
        <button type="button" onClick={loadLogs} className="btn-ghost mt-3 w-full py-2">
          Показать последние записи
        </button>
        {showLogs && (
          <pre
            className="mt-3 max-h-64 overflow-auto rounded-xl bg-surface-base p-3 font-mono text-[10.5px] leading-relaxed text-ink-muted"
            data-selectable
          >
            {logs.length > 0 ? logs.join("\n") : "пусто"}
          </pre>
        )}
      </section>

      <section className="card border-state-warn/25 px-4 py-4">
        <p className="text-[13px] font-medium text-state-warn">Аварийное снятие блокировки</p>
        <p className="mt-1.5 text-[12px] leading-relaxed text-ink-muted">
          Вернёт интернет немедленно и выключит защиту, пока вы не включите её
          сами. Нужно, если туннель не поднимается, а работать надо сейчас.
        </p>

        {confirmUnlock ? (
          <div className="mt-3 flex gap-2">
            <button
              type="button"
              onClick={unlock}
              disabled={unlocking}
              className="btn-danger flex-1"
            >
              {unlocking && <Loader2 size={14} className="animate-spin" aria-hidden />}
              Да, снять защиту
            </button>
            <button
              type="button"
              onClick={() => setConfirmUnlock(false)}
              className="btn-ghost"
            >
              Отмена
            </button>
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setConfirmUnlock(true)}
            className="btn-ghost mt-3 w-full py-2"
          >
            Снять блокировку
          </button>
        )}

        <p className="mt-3 text-[11px] leading-relaxed text-ink-faint">
          То же самое из консоли администратора, если интерфейс недоступен:
          <br />
          <code className="font-mono text-ink-muted" data-selectable>
            proxyapp-service.exe --release-lockdown
          </code>
        </p>
      </section>
    </div>
  );
}

function StatusIcon({ status }: { status: CheckStatus }) {
  const common = { size: 16, className: "mt-0.5 shrink-0", "aria-hidden": true } as const;
  switch (status) {
    case "pass":
      return <CheckCircle2 {...common} className={`${common.className} text-state-ok`} />;
    case "fail":
      return <XCircle {...common} className={`${common.className} text-state-bad`} />;
    case "warn":
      return <AlertTriangle {...common} className={`${common.className} text-state-warn`} />;
    default:
      return <CircleHelp {...common} className={`${common.className} text-ink-faint`} />;
  }
}
