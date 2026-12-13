// Shapes the service sends. They mirror the Rust definitions in
// `proxy-core` and `proxy-ipc`; when one side changes, the protocol version
// is bumped and the service refuses an interface that did not change with it.

export type ProxyKind = "socks5" | "http";

export interface ProxyProfile {
  id: string;
  name: string;
  kind: ProxyKind;
  host: string;
  port: number;
  username?: string | null;
  /** The password itself never crosses this boundary; only whether one exists. */
  has_password: boolean;
}

export type ConnectionKind =
  | "disconnected"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "disconnecting"
  | "failed";

export interface ConnectionStateDto {
  kind: ConnectionKind;
  label: string;
  attempt: number;
}

export interface TrafficStats {
  uplink_bytes: number;
  downlink_bytes: number;
  uplink_bps: number;
  downlink_bps: number;
  connected_since_ms: number | null;
}

export interface StatusSnapshot {
  state: ConnectionStateDto;
  active_profile: ProxyProfile | null;
  public_ip: string | null;
  update_available?: string | null;
  lockdown_active: boolean;
  lockdown_filter_count: number;
  strict_kill_switch: boolean;
  dns_protected: boolean;
  ipv6_blocked: boolean;
  tunnel_up: boolean;
  stats: TrafficStats;
  last_error: string | null;
  reconnect_attempt: number;
}

export type Ipv6Mode = "block" | "tunnel";
export type Theme = "dark" | "light" | "system";

export interface Settings {
  launch_at_startup: boolean;
  auto_connect: boolean;
  strict_kill_switch: boolean;
  auto_reconnect: boolean;
  health_interval_secs: number;
  max_reconnect_attempts: number;
  dns_protection: boolean;
  ipv6_mode: Ipv6Mode;
  allow_lan: boolean;
  notifications: boolean;
  auto_update: boolean;
  theme: Theme;
  active_profile: string | null;
}

/** Launch at sign-in; `minimized` keeps the window in the tray. */
export interface Autostart {
  enabled: boolean;
  minimized: boolean;
}

export type CheckStatus = "pass" | "fail" | "warn" | "unknown";

export interface CheckResult {
  status: CheckStatus;
  detail: string;
}

export interface DiagnosticsReport {
  generated_at_ms: number;
  public_ipv4: string | null;
  public_ipv6: string | null;
  expected_exit_ip: string | null;
  /** Pairs of [name, result], in the order the service ran them. */
  checks: [string, CheckResult][];
}

export interface ServiceInfo {
  available: boolean;
  service_version: string | null;
  engine_version: string | null;
  error: string | null;
}
