import { invoke } from "@tauri-apps/api/core";

import type {
  Autostart,
  DiagnosticsReport,
  ProxyProfile,
  ServiceInfo,
  Settings,
  StatusSnapshot,
} from "./types";

// Every call goes to the service through the Rust side. The browser context
// has no network access of its own, which is deliberate: the interface should
// not be able to reach anything the service has not agreed to.

export const api = {
  serviceInfo: () => invoke<ServiceInfo>("service_info"),
  status: () => invoke<StatusSnapshot>("status"),

  listProfiles: () => invoke<ProxyProfile[]>("list_profiles"),
  addProfileFromUrl: (name: string, url: string) =>
    invoke<ProxyProfile[]>("add_profile_from_url", { name, url }),
  saveProfile: (profile: ProxyProfile, password: string | null) =>
    invoke<ProxyProfile[]>("save_profile", { profile, password }),
  deleteProfile: (id: string) => invoke<ProxyProfile[]>("delete_profile", { id }),
  testProfile: (id: string) => invoke<number>("test_profile", { id }),

  connect: (profileId: string) => invoke<void>("connect", { profileId }),
  disconnect: () => invoke<void>("disconnect"),

  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<Settings>("save_settings", { settings }),

  diagnostics: () => invoke<DiagnosticsReport>("diagnostics"),
  logs: (lines: number) => invoke<string[]>("logs", { lines }),
  releaseLockdown: () => invoke<void>("release_lockdown"),

  // Автозапуск окна живёт в реестре пользователя, а не в настройках службы:
  // он касается того, кто вошёл в систему, а не машины целиком.
  getAutostart: () => invoke<Autostart>("get_autostart"),
  setAutostart: (value: Autostart) => invoke<Autostart>("set_autostart", { ...value }),
};

/** Turns whatever `invoke` rejected with into a line a person can read. */
export function errorText(error: unknown): string {
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  return String(error);
}

export function formatBytes(bytes: number): string {
  const units = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return unit === 0 ? `${bytes} ${units[0]}` : `${value.toFixed(1)} ${units[unit]}`;
}

/** Speed, as the dashboard shows it. */
export function formatSpeed(bytesPerSecond: number): string {
  if (bytesPerSecond < 1) return "0 КБ/с";
  const units = ["Б/с", "КБ/с", "МБ/с", "ГБ/с"];
  let value = bytesPerSecond;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

/** Elapsed time since a moment, as `ч:мм:сс`. */
export function formatDuration(sinceMs: number | null): string {
  if (!sinceMs) return "—";
  const seconds = Math.max(0, Math.floor((Date.now() - sinceMs) / 1000));
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  const pad = (n: number) => String(n).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}
