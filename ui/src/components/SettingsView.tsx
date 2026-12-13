import { useCallback, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";

import { api, errorText } from "../api";
import type { Autostart, Settings, StatusSnapshot } from "../types";

interface Props {
  settings: Settings | null;
  status: StatusSnapshot | null;
  onChanged: (settings: Settings) => void;
  onError: (message: string) => void;
}

export default function SettingsView({ settings, status, onChanged, onError }: Props) {
  const [draft, setDraft] = useState<Settings | null>(settings);
  const [saving, setSaving] = useState(false);
  const [confirmStrictOff, setConfirmStrictOff] = useState(false);
  const [confirmStrictOn, setConfirmStrictOn] = useState(false);
  // Autostart is not part of the service's settings: it is a value in this
  // user's registry hive, so it is read and written separately.
  const [autostart, setAutostart] = useState<Autostart>({ enabled: false, minimized: false });

  useEffect(() => setDraft(settings), [settings]);

  useEffect(() => {
    void api
      .getAutostart()
      .then(setAutostart)
      .catch(() => setAutostart({ enabled: false, minimized: false }));
  }, []);

  const toggleAutostart = useCallback(
    async (next: Autostart) => {
      const before = autostart;
      setAutostart(next);
      try {
        setAutostart(await api.setAutostart(next));
      } catch (e) {
        setAutostart(before);
        onError(errorText(e));
      }
    },
    [autostart, onError],
  );

  if (!draft) {
    return (
      <div className="flex items-center justify-center py-12 text-ink-faint">
        <Loader2 size={18} className="animate-spin" aria-hidden />
      </div>
    );
  }

  const apply = async (next: Settings) => {
    setDraft(next);
    setSaving(true);
    try {
      onChanged(await api.saveSettings(next));
    } catch (e) {
      // Put the old values back: a switch that stayed flipped after the save
      // failed would be a lie about what the service is doing.
      setDraft(settings);
      onError(errorText(e));
    } finally {
      setSaving(false);
    }
  };

  const toggle = (key: keyof Settings) => (value: boolean) => {
    // The kill switch is the one setting worth a question in both directions.
    // Turning it off removes the protection; turning it on takes the internet
    // away at once, which is exactly what someone who has just ticked a box
    // in a settings window does not expect to happen.
    if (key === "strict_kill_switch") {
      if (value) setConfirmStrictOn(true);
      else setConfirmStrictOff(true);
      return;
    }
    void apply({ ...draft, [key]: value });
  };

  return (
    <div className="space-y-3">
      <Group title="Защита">
        <Switch
          label="Строгий режим"
          hint="Интернет остаётся заблокированным даже после отключения и после перезагрузки, пока вы сами не снимете защиту."
          checked={draft.strict_kill_switch}
          onChange={toggle("strict_kill_switch")}
        />
        {confirmStrictOn && (
          <div className="mx-4 mb-3 rounded-xl border border-state-warn/30 bg-state-warn/5 px-3 py-2.5">
            <p className="text-[12px] leading-relaxed text-ink-normal">
              Интернет отключится <span className="font-medium text-ink-bright">сразу</span> и
              останется отключённым, пока вы не подключитесь к серверу, — в том числе
              после перезагрузки. Если что-то пойдёт не так, интернет вернут кнопка
              «Снять блокировку» на вкладке «Проверка» или ярлык «proxyapp — вернуть
              интернет» в меню «Пуск».
            </p>
            <div className="mt-2.5 flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setConfirmStrictOn(false);
                  void apply({ ...draft, strict_kill_switch: true });
                }}
                className="btn-primary px-3 py-1.5"
              >
                Включить
              </button>
              <button
                type="button"
                onClick={() => setConfirmStrictOn(false)}
                className="btn-ghost px-3 py-1.5"
              >
                Отмена
              </button>
            </div>
          </div>
        )}
        {confirmStrictOff && (
          <div className="mx-4 mb-3 rounded-xl border border-state-warn/30 bg-state-warn/5 px-3 py-2.5">
            <p className="text-[12px] leading-relaxed text-ink-normal">
              Без строгого режима трафик пойдёт напрямую, как только туннель
              выключен. Пока он включён, утечка невозможна даже при падении
              программы.
            </p>
            <div className="mt-2.5 flex gap-2">
              <button
                type="button"
                onClick={() => {
                  setConfirmStrictOff(false);
                  void apply({ ...draft, strict_kill_switch: false });
                }}
                className="btn-danger px-3 py-1.5"
              >
                Всё равно выключить
              </button>
              <button
                type="button"
                onClick={() => setConfirmStrictOff(false)}
                className="btn-ghost px-3 py-1.5"
              >
                Оставить
              </button>
            </div>
          </div>
        )}
        <Switch
          label="Защита DNS"
          hint="Запросы имён идут только через туннель, в том числе к роутеру."
          checked={draft.dns_protection}
          onChange={toggle("dns_protection")}
        />
        <Choice
          label="IPv6"
          hint="Прокси по IPv4 не умеет нести IPv6, поэтому по умолчанию он закрыт."
          value={draft.ipv6_mode}
          options={[
            { value: "block", label: "Блокировать" },
            { value: "tunnel", label: "В туннель" },
          ]}
          onChange={(value) => apply({ ...draft, ipv6_mode: value as Settings["ipv6_mode"] })}
        />
        <Switch
          label="Локальная сеть"
          hint="Принтеры, NAS и роутер остаются доступны. DNS из этого исключения вырезан."
          checked={draft.allow_lan}
          onChange={toggle("allow_lan")}
        />
      </Group>

      <Group title="Подключение">
        <Switch
          label="Запускать при входе в систему"
          hint="Защита работает и без этого: служба запускается вместе с Windows, до входа пользователя."
          checked={autostart.enabled}
          onChange={(enabled) => void toggleAutostart({ ...autostart, enabled })}
        />
        {autostart.enabled && (
          <Switch
            label="Запускать свёрнутым в трей"
            hint="Без окна: только значок возле часов. Двойной щелчок по нему открывает окно."
            checked={autostart.minimized}
            onChange={(minimized) => void toggleAutostart({ ...autostart, minimized })}
          />
        )}
        <Switch
          label="Подключаться автоматически"
          hint="Соединение поднимается сразу при запуске службы."
          checked={draft.auto_connect}
          onChange={toggle("auto_connect")}
        />
        <Switch
          label="Восстанавливать соединение"
          hint="После обрыва попытки идут с нарастающей паузой, защита при этом не снимается."
          checked={draft.auto_reconnect}
          onChange={toggle("auto_reconnect")}
        />
        <NumberRow
          label="Проверка связи, с"
          hint="Как часто спрашивать прокси, жив ли он."
          value={draft.health_interval_secs}
          min={3}
          max={300}
          onChange={(value) => apply({ ...draft, health_interval_secs: value })}
        />
        <NumberRow
          label="Попыток восстановления"
          hint="0 — пробовать без конца."
          value={draft.max_reconnect_attempts}
          min={0}
          max={1000}
          onChange={(value) => apply({ ...draft, max_reconnect_attempts: value })}
        />
      </Group>

      <Group title="Прочее">
        <Switch
          label="Уведомления"
          hint="Сообщать, когда туннель пропал, вернулся или подключиться не удалось."
          checked={draft.notifications}
          onChange={toggle("notifications")}
        />
      </Group>

      <Group title="Обновления">
        <Switch
          label="Обновлять автоматически"
          hint="Новая версия скачивается с GitHub, проверяется по подписи и ставится, когда туннель выключен."
          checked={draft.auto_update}
          onChange={toggle("auto_update")}
        />
      </Group>

      <p className="px-1 pb-2 text-[11px] leading-relaxed text-ink-faint">
        {saving ? "Сохраняю…" : "Изменения применяются сразу."}
        {status?.lockdown_active
          ? " Правила брандмауэра обновляются без переподключения."
          : ""}
      </p>
    </div>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="card overflow-hidden">
      <h2 className="border-b border-surface-border px-4 py-2.5 text-[11px] uppercase tracking-[0.12em] text-ink-faint">
        {title}
      </h2>
      <div className="divide-y divide-surface-border/70">{children}</div>
    </section>
  );
}

function Switch({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string;
  hint?: string;
  checked: boolean;
  onChange: (value: boolean) => void;
}) {
  return (
    <label className="flex cursor-pointer items-start justify-between gap-3 px-4 py-3">
      <span className="min-w-0">
        <span className="block text-[13px] text-ink-bright">{label}</span>
        {hint && (
          <span className="mt-0.5 block text-[11px] leading-relaxed text-ink-faint">{hint}</span>
        )}
      </span>
      <input
        type="checkbox"
        className="peer sr-only"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span
        aria-hidden
        className={`relative mt-0.5 h-[22px] w-[38px] shrink-0 rounded-full transition-colors duration-200 peer-focus-visible:ring-2 peer-focus-visible:ring-accent/70 ${
          checked ? "bg-accent" : "bg-surface-border"
        }`}
      >
        <span
          className={`absolute top-[3px] h-4 w-4 rounded-full bg-white transition-all duration-200 ${
            checked ? "left-[19px]" : "left-[3px]"
          }`}
        />
      </span>
    </label>
  );
}

function Choice({
  label,
  hint,
  value,
  options,
  onChange,
}: {
  label: string;
  hint?: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
}) {
  return (
    <div className="px-4 py-3">
      <p className="text-[13px] text-ink-bright">{label}</p>
      {hint && <p className="mt-0.5 text-[11px] leading-relaxed text-ink-faint">{hint}</p>}
      <div className="mt-2 inline-flex rounded-lg border border-surface-border p-0.5">
        {options.map((option) => (
          <button
            key={option.value}
            type="button"
            onClick={() => onChange(option.value)}
            className={`rounded-md px-3 py-1 text-[12px] transition-colors ${
              value === option.value
                ? "bg-accent text-white"
                : "text-ink-muted hover:text-ink-bright"
            }`}
          >
            {option.label}
          </button>
        ))}
      </div>
    </div>
  );
}

function NumberRow({
  label,
  hint,
  value,
  min,
  max,
  onChange,
}: {
  label: string;
  hint?: string;
  value: number;
  min: number;
  max: number;
  onChange: (value: number) => void;
}) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);

  const commit = () => {
    const parsed = Number.parseInt(text, 10);
    if (Number.isNaN(parsed) || parsed < min || parsed > max) {
      setText(String(value));
      return;
    }
    if (parsed !== value) onChange(parsed);
  };

  return (
    <div className="flex items-center justify-between gap-3 px-4 py-3">
      <span className="min-w-0">
        <span className="block text-[13px] text-ink-bright">{label}</span>
        {hint && (
          <span className="mt-0.5 block text-[11px] leading-relaxed text-ink-faint">{hint}</span>
        )}
      </span>
      <input
        type="number"
        className="field w-20 shrink-0 text-right tabular-nums"
        value={text}
        min={min}
        max={max}
        onChange={(e) => setText(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => e.key === "Enter" && commit()}
      />
    </div>
  );
}
