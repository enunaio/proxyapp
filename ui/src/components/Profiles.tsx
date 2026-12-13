import { useState } from "react";
import { Check, Loader2, Pencil, Plus, Trash2, Zap } from "lucide-react";

import { api, errorText } from "../api";
import type { ProxyProfile, Settings } from "../types";

interface Props {
  profiles: ProxyProfile[];
  /** The profile the service is using right now, if any. */
  activeId: string | null;
  /** The profile chosen for the next connection. */
  selectedId: string | null;
  onChanged: (profiles: ProxyProfile[]) => void;
  onSelect: (id: string) => void;
  onError: (message: string) => void;
}

export default function Profiles({
  profiles,
  activeId,
  selectedId,
  onChanged,
  onSelect,
  onError,
}: Props) {
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<string | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [latency, setLatency] = useState<Record<string, string>>({});
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null);

  const test = async (id: string) => {
    setTesting(id);
    setLatency((previous) => ({ ...previous, [id]: "" }));
    try {
      const ms = await api.testProfile(id);
      setLatency((previous) => ({ ...previous, [id]: `${ms} мс` }));
    } catch (e) {
      setLatency((previous) => ({ ...previous, [id]: "нет связи" }));
      onError(errorText(e));
    } finally {
      setTesting(null);
    }
  };

  const remove = async (id: string) => {
    try {
      onChanged(await api.deleteProfile(id));
      setConfirmDelete(null);
    } catch (e) {
      onError(errorText(e));
    }
  };

  return (
    <div className="space-y-3">
      {profiles.length === 0 && !adding && (
        <section className="card px-5 py-8 text-center">
          <p className="text-[14px] font-medium text-ink-bright">Серверов пока нет</p>
          <p className="mx-auto mt-1.5 max-w-[260px] text-[12px] leading-relaxed text-ink-muted">
            Вставьте строку подключения, которую выдал ваш VPS. Схему
            <span className="font-mono text-ink-normal"> socks5:// </span>
            писать не обязательно.
          </p>
          <button type="button" onClick={() => setAdding(true)} className="btn-primary mt-4">
            <Plus size={15} aria-hidden />
            Добавить сервер
          </button>
        </section>
      )}

      {profiles.map((profile) => {
        const inUse = profile.id === activeId;
        const chosen = profile.id === (selectedId ?? activeId);

        if (editing === profile.id) {
          return (
            <ProfileForm
              key={profile.id}
              profile={profile}
              onCancel={() => setEditing(null)}
              onSaved={(updated) => {
                onChanged(updated);
                setEditing(null);
              }}
              onError={onError}
            />
          );
        }

        return (
          <section
            key={profile.id}
            className={`card px-4 py-3.5 transition-colors ${
              chosen ? "border-accent/50" : "hover:border-surface-hover"
            }`}
          >
            <div className="flex items-start justify-between gap-3">
              <button
                type="button"
                onClick={() => onSelect(profile.id)}
                className="min-w-0 flex-1 text-left"
                title="Использовать этот сервер"
              >
                <p className="flex items-center gap-2 text-[14px] font-medium text-ink-bright">
                  <span className="truncate">{profile.name}</span>
                  {inUse ? (
                    <span className="shrink-0 rounded-full bg-state-ok/15 px-2 py-0.5 text-[10px] font-medium text-state-ok">
                      подключён
                    </span>
                  ) : chosen ? (
                    <span className="shrink-0 rounded-full bg-accent/15 px-2 py-0.5 text-[10px] font-medium text-accent">
                      выбран
                    </span>
                  ) : null}
                </p>
                <p className="mt-1 truncate font-mono text-[12px] text-ink-muted">
                  {profile.kind} · {profile.host}:{profile.port}
                </p>
                <p className="mt-1 text-[11px] text-ink-faint">
                  {profile.username ? `Пользователь ${profile.username}` : "Без авторизации"}
                  {profile.has_password ? " · пароль сохранён" : ""}
                  {latency[profile.id] ? ` · ${latency[profile.id]}` : ""}
                </p>
              </button>

              <div className="flex shrink-0 gap-1.5">
                <IconButton
                  title="Проверить связь с сервером"
                  onClick={() => test(profile.id)}
                  disabled={testing === profile.id}
                >
                  {testing === profile.id ? (
                    <Loader2 size={14} className="animate-spin" aria-hidden />
                  ) : (
                    <Zap size={14} aria-hidden />
                  )}
                </IconButton>
                <IconButton title="Изменить" onClick={() => setEditing(profile.id)}>
                  <Pencil size={14} aria-hidden />
                </IconButton>
                <IconButton
                  title="Удалить"
                  danger
                  onClick={() => setConfirmDelete(profile.id)}
                >
                  <Trash2 size={14} aria-hidden />
                </IconButton>
              </div>
            </div>

            {confirmDelete === profile.id && (
              <div className="mt-3 rounded-xl border border-state-bad/30 bg-state-bad/5 px-3 py-2.5">
                <p className="text-[12px] text-ink-normal">
                  Удалить «{profile.name}»? Сохранённый пароль тоже будет стёрт.
                </p>
                <div className="mt-2.5 flex gap-2">
                  <button
                    type="button"
                    onClick={() => remove(profile.id)}
                    className="btn-danger px-3 py-1.5"
                  >
                    Удалить
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmDelete(null)}
                    className="btn-ghost px-3 py-1.5"
                  >
                    Отмена
                  </button>
                </div>
              </div>
            )}
          </section>
        );
      })}

      {adding ? (
        <ProfileForm
          onCancel={() => setAdding(false)}
          onSaved={(updated) => {
            onChanged(updated);
            setAdding(false);
          }}
          onError={onError}
        />
      ) : (
        profiles.length > 0 && (
          <button
            type="button"
            onClick={() => setAdding(true)}
            className="btn-ghost w-full py-2.5"
          >
            <Plus size={15} aria-hidden />
            Добавить сервер
          </button>
        )
      )}
    </div>
  );
}

function IconButton({
  title,
  onClick,
  disabled,
  danger,
  children,
}: {
  title: string;
  onClick: () => void;
  disabled?: boolean;
  danger?: boolean;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      title={title}
      aria-label={title}
      onClick={onClick}
      disabled={disabled}
      className={`rounded-lg border border-surface-border p-2 text-ink-muted transition-colors disabled:opacity-50 ${
        danger
          ? "hover:border-state-bad/40 hover:text-state-bad"
          : "hover:bg-surface-hover hover:text-ink-bright"
      }`}
    >
      {children}
    </button>
  );
}

/**
 * One form for both adding and editing.
 *
 * Editing takes the same connection string as adding, and leaving it empty
 * keeps whatever is stored. That matters: the password is not readable from
 * here — the service never sends it — so an edit form that demanded the whole
 * string again would force the person to find their password to rename a
 * server.
 */
function ProfileForm({
  profile,
  onCancel,
  onSaved,
  onError,
}: {
  profile?: ProxyProfile;
  onCancel: () => void;
  onSaved: (profiles: ProxyProfile[]) => void;
  onError: (message: string) => void;
}) {
  const editing = profile !== undefined;
  const [name, setName] = useState(profile?.name ?? "");
  const [url, setUrl] = useState("");
  const [saving, setSaving] = useState(false);

  const save = async () => {
    setSaving(true);
    try {
      const trimmedName = name.trim() || "Мой сервер";
      const trimmedUrl = url.trim();

      if (!editing) {
        onSaved(await api.addProfileFromUrl(trimmedName, trimmedUrl));
      } else if (trimmedUrl.length === 0) {
        // Name only: everything else stays, password included.
        onSaved(await api.saveProfile({ ...profile!, name: trimmedName }, null));
      } else {
        // A new connection string replaces the address and the credentials.
        // Done by deleting and re-adding, so that the one parser in the
        // service stays the only thing that understands the format.
        await api.deleteProfile(profile!.id);
        onSaved(await api.addProfileFromUrl(trimmedName, trimmedUrl));
      }
      setUrl("");
    } catch (e) {
      onError(errorText(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="card px-4 py-4">
      <p className="text-[13px] font-medium text-ink-bright">
        {editing ? "Изменить сервер" : "Новый сервер"}
      </p>

      <label className="mt-3 block">
        <span className="row-label">Название</span>
        <input
          className="field mt-1"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Мой VPS"
          maxLength={64}
        />
      </label>

      <label className="mt-3 block">
        <span className="row-label">
          Строка подключения{editing ? " — оставьте пустой, чтобы не менять" : ""}
        </span>
        <input
          className="field mt-1 font-mono"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder={editing ? "не меняется" : "user:пароль@203.0.113.10:1080"}
          autoComplete="off"
          spellCheck={false}
          type="password"
        />
      </label>
      <p className="mt-1.5 text-[11px] leading-relaxed text-ink-faint">
        Пароль уходит прямо в защищённое хранилище Windows и нигде больше не
        сохраняется. Поле скрыто, чтобы он не остался на экране.
      </p>

      <div className="mt-4 flex gap-2">
        <button
          type="button"
          onClick={save}
          disabled={saving || (!editing && url.trim().length === 0)}
          className="btn-primary flex-1"
        >
          {saving ? (
            <Loader2 size={15} className="animate-spin" aria-hidden />
          ) : (
            <Check size={15} aria-hidden />
          )}
          Сохранить
        </button>
        <button type="button" onClick={onCancel} className="btn-ghost">
          Отмена
        </button>
      </div>
    </section>
  );
}

/** Convenience for the caller: the profile a connection should use. */
export function chooseProfile(
  profiles: ProxyProfile[],
  settings: Settings | null,
  activeId: string | null,
): ProxyProfile | null {
  return (
    profiles.find((p) => p.id === activeId) ??
    profiles.find((p) => p.id === settings?.active_profile) ??
    profiles[0] ??
    null
  );
}
