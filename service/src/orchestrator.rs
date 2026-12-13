//! The part that decides what happens when.
//!
//! One task owns all of the mutable state. Commands arrive on a channel and
//! are handled one at a time, so there is no way for "connect" and "the
//! health check failed" to interleave half-way through and leave the
//! firewall describing one world while the engine lives in another.
//!
//! The rule everything else serves: **the lockdown goes on before the engine
//! starts and comes off only when the user says so.** Every path through
//! this file is written so that an early return cannot skip it.

use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use proxy_core::diagnostics::TrafficStats;
use proxy_core::{ConnectionState, ProxyProfile, Secret, Settings, StateMachine, Transition};
use proxy_engine::config::EngineConfig;
use proxy_engine::{health, Engine, EngineHandle, EnginePaths, TUN_INTERFACE_NAME};
use proxy_ipc::protocol::{ConnectionStateDto, StatusSnapshot};
use proxy_platform::{
    BootstrapAllow, InterfaceInfo, LockdownPolicy, LockdownState, NativePlatform, PlatformNetwork,
    Protocol,
};
use tokio::sync::{mpsc, oneshot, watch};

use crate::store::{PersistedState, Store};

/// How long to wait for the tunnel adapter to appear before giving up.
const TUN_WAIT: Duration = Duration::from_secs(15);
/// How long a single health probe may take.
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);

pub enum Command {
    Connect {
        profile_id: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Disconnect {
        reply: oneshot::Sender<Result<()>>,
    },
    ReleaseLockdown {
        reply: oneshot::Sender<Result<()>>,
    },
    SettingsChanged,
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
pub struct Handle {
    commands: mpsc::Sender<Command>,
    status: watch::Receiver<StatusSnapshot>,
}

impl Handle {
    pub async fn connect(&self, profile_id: String) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::Connect { profile_id, reply })
            .await
            .map_err(|_| anyhow!("служба не принимает команды"))?;
        rx.await.map_err(|_| anyhow!("служба не ответила"))?
    }

    pub async fn disconnect(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::Disconnect { reply })
            .await
            .map_err(|_| anyhow!("служба не принимает команды"))?;
        rx.await.map_err(|_| anyhow!("служба не ответила"))?
    }

    pub async fn release_lockdown(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.commands
            .send(Command::ReleaseLockdown { reply })
            .await
            .map_err(|_| anyhow!("служба не принимает команды"))?;
        rx.await.map_err(|_| anyhow!("служба не ответила"))?
    }

    pub async fn settings_changed(&self) {
        let _ = self.commands.send(Command::SettingsChanged).await;
    }

    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.commands.send(Command::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }

    pub fn status(&self) -> StatusSnapshot {
        self.status.borrow().clone()
    }
}

pub struct Orchestrator {
    store: Arc<Store>,
    platform: Arc<NativePlatform>,
    engine: Engine,

    machine: StateMachine,
    handle: Option<EngineHandle>,
    tunnel: Option<InterfaceInfo>,
    active: Option<ProxyProfile>,
    server_ip: Option<IpAddr>,

    public_ip: Option<String>,
    last_error: Option<String>,
    attempt: u32,
    retry_at: Option<Instant>,
    connected_since: Option<u64>,
    /// When the proxy was last asked whether it is alive.
    ///
    /// Deliberately separate from `connected_since`, which is the start of
    /// the session and never moves. Using one value for both meant that once
    /// the first interval had elapsed, every later tick looked overdue and
    /// the proxy was probed once a second for as long as the connection
    /// lasted.
    last_probe_at: Option<Instant>,
    /// When the external address was last looked up, successfully or not.
    ///
    /// Throttled for the same reason the health probe is: an address that
    /// cannot be fetched must not turn into a request per second.
    last_ip_lookup: Option<Instant>,
    /// Last reading of the firewall state, and when it was taken.
    ///
    /// Asking the filtering engine means opening a session and probing every
    /// reserved filter slot. That is fine now and then and wasteful once a
    /// second, which is how often the dashboard refreshes. The cache is
    /// dropped the moment this program changes the rules, so it can never
    /// show a stale answer for something we did ourselves.
    lockdown_cache: Option<(LockdownState, Instant)>,
    last_counters: Option<(u64, u64, Instant)>,
    stats: TrafficStats,

    status_tx: watch::Sender<StatusSnapshot>,
}

impl Orchestrator {
    pub fn spawn(
        store: Arc<Store>,
        platform: Arc<NativePlatform>,
        engine: Engine,
    ) -> (Handle, tokio::task::JoinHandle<()>) {
        let settings = store.settings();
        let (status_tx, status_rx) = watch::channel(StatusSnapshot::default());
        let (command_tx, command_rx) = mpsc::channel(32);

        let orchestrator = Orchestrator {
            store,
            platform,
            engine,
            machine: StateMachine::new(settings.strict_kill_switch),
            handle: None,
            tunnel: None,
            active: None,
            server_ip: None,
            public_ip: None,
            last_error: None,
            attempt: 0,
            retry_at: None,
            connected_since: None,
            last_probe_at: None,
            lockdown_cache: None,
            last_ip_lookup: None,
            last_counters: None,
            stats: TrafficStats::default(),
            status_tx,
        };

        let task = tokio::spawn(orchestrator.run(command_rx));
        (
            Handle {
                commands: command_tx,
                status: status_rx,
            },
            task,
        )
    }

    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        self.reconcile_on_start().await;

        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                command = commands.recv() => {
                    match command {
                        None => break,
                        Some(Command::Shutdown { reply }) => {
                            self.on_shutdown().await;
                            let _ = reply.send(());
                            break;
                        }
                        Some(command) => self.handle_command(command).await,
                    }
                }
                _ = ticker.tick() => {
                    self.tick().await;
                }
            }
            self.publish();
        }
    }

    // ── Startup ─────────────────────────────────────────────────────────────

    /// Brings the world back to what the user last asked for.
    ///
    /// Runs before anything else can happen, and errs towards protection: if
    /// the stored state says a lockdown was wanted, it goes back on
    /// immediately, before any attempt to reach the proxy. A machine that
    /// boots into "blocked" is recoverable; one that boots into "open while
    /// we think about it" has already leaked.
    async fn reconcile_on_start(&mut self) {
        let settings = self.store.settings();
        let persisted = self.store.state();
        self.machine.set_strict(settings.strict_kill_switch);

        let actual = self.platform.lockdown_state().ok();
        let filters = actual.as_ref().map(|s| s.filter_count).unwrap_or(0);
        tracing::info!(
            lockdown_wanted = persisted.lockdown_wanted,
            filters,
            strict = settings.strict_kill_switch,
            "служба запускается"
        );

        // Strict mode promises that nothing leaves outside the tunnel. On a
        // machine where no server has ever been configured there is no
        // tunnel to be outside of, and engaging anyway would cut the
        // internet the moment the program is installed — before the person
        // has had a chance to type in their proxy. So the promise only
        // starts applying once there is something to connect to.
        let configured = persisted.active_profile.is_some()
            || settings.active_profile.is_some()
            || !self.store.profiles().is_empty();

        if persisted.lockdown_wanted || (settings.strict_kill_switch && configured) {
            if let Err(e) = self.engage_lockdown(None) {
                tracing::error!(error = %e, "не удалось восстановить блокировку при запуске");
                self.last_error = Some(format!("блокировка не восстановлена: {e}"));
            }
        } else if filters > 0 {
            // Filters left over from a previous run that the user has since
            // turned off. Clean up rather than leave a machine mysteriously
            // offline.
            tracing::info!("снимаю оставшиеся фильтры: строгий режим выключен");
            let _ = self.platform.release_lockdown();
        }

        if settings.auto_connect && persisted.connect_wanted {
            if let Some(id) = persisted
                .active_profile
                .clone()
                .or_else(|| settings.active_profile.clone())
            {
                tracing::info!("автоподключение к сохранённому профилю");
                if let Err(e) = self.start_connect(&id).await {
                    tracing::warn!(error = %e, "автоподключение не удалось");
                }
            }
        }
        self.publish();
    }

    async fn on_shutdown(&mut self) {
        // Stop the engine, but leave the firewall exactly as the user's
        // settings demand. A service stopping — for an update, say — is not
        // permission to open the machine up.
        if let Some(handle) = self.handle.take() {
            let _ = handle.stop().await;
        }
        tracing::info!("служба останавливается, блокировка остаётся по настройкам");
    }

    // ── Commands ────────────────────────────────────────────────────────────

    async fn handle_command(&mut self, command: Command) {
        match command {
            Command::Connect { profile_id, reply } => {
                let result = self.start_connect(&profile_id).await;
                if let Err(e) = &result {
                    self.last_error = Some(e.to_string());
                }
                let _ = reply.send(result);
            }
            Command::Disconnect { reply } => {
                let result = self.do_disconnect().await;
                let _ = reply.send(result);
            }
            Command::ReleaseLockdown { reply } => {
                let result = self.do_release().await;
                let _ = reply.send(result);
            }
            Command::SettingsChanged => {
                let settings = self.store.settings();
                self.machine.set_strict(settings.strict_kill_switch);
                // Re-apply, so that toggling "allow LAN" or "block IPv6"
                // takes effect without reconnecting.
                if self.machine.lockdown_required() {
                    let luid = self.tunnel.as_ref().map(|t| t.luid);
                    if let Err(e) = self.engage_lockdown(luid) {
                        tracing::error!(error = %e, "не удалось применить настройки к блокировке");
                    }
                } else if matches!(self.machine.state(), ConnectionState::Disconnected) {
                    let _ = self.platform.release_lockdown();
                    self.persist(false);
                }
            }
            Command::Shutdown { .. } => unreachable!("обрабатывается в run"),
        }
    }

    // ── Connecting ──────────────────────────────────────────────────────────

    async fn start_connect(&mut self, profile_id: &str) -> Result<()> {
        let profile = self
            .store
            .profile(profile_id)
            .ok_or_else(|| anyhow!("профиль не найден"))?;
        let password = self.store.password(profile_id)?;

        self.machine.apply(Transition::Connect)?;
        self.active = Some(profile.clone());
        self.attempt = 0;
        self.retry_at = None;
        self.last_error = None;
        self.publish();

        match self.bring_up(&profile, password.as_ref()).await {
            Ok(()) => {
                self.machine.apply(Transition::HealthConfirmed)?;
                self.connected_since = Some(now_ms());
                self.last_probe_at = Some(Instant::now());
                self.last_error = None;
                self.persist(true);
                tracing::info!(profile = %profile.name, "подключено");
                Ok(())
            }
            Err(e) => {
                tracing::warn!(error = %e, "подключиться не удалось");
                self.teardown_engine().await;
                // The lockdown stays. The user asked to be protected; the
                // fact that we could not reach the proxy is precisely when
                // that matters most.
                let settings = self.store.settings();
                if settings.auto_reconnect && is_transient(&e) {
                    self.attempt = 1;
                    self.machine.apply(Transition::RetryAttempt(1))?;
                    self.retry_at = Some(Instant::now() + settings.backoff_for(1));
                } else {
                    self.machine.apply(Transition::GiveUp(e.to_string()))?;
                }
                self.persist(true);
                Err(e)
            }
        }
    }

    /// The connection sequence, in the order that keeps the machine closed
    /// at every step.
    async fn bring_up(&mut self, profile: &ProxyProfile, password: Option<&Secret>) -> Result<()> {
        // 1. Work out the server's address.
        //
        //    A literal address needs nothing. A name is looked up, and if the
        //    lookup fails — which is what happens in strict mode, because the
        //    lockdown that is already in place blocks DNS — the answer from
        //    last time is used instead. Without that fallback, a machine set
        //    to protect itself across reboots could never reconnect to a
        //    server written as a name.
        let server_ip = self.resolve_server(profile)?;
        self.server_ip = Some(server_ip);

        // 2. Close the machine before anything reaches for the network.
        self.engage_lockdown(None)
            .context("не удалось включить блокировку")?;

        // 3. Ask the proxy whether it is actually there, through the one
        //    hole just opened. Doing this before the tunnel exists is what
        //    turns "the tunnel came up and then everything broke" into a
        //    plain, readable error.
        health::probe(profile, password, PROBE_TIMEOUT)
            .await
            .map_err(|e| anyhow!("{e}"))?;

        // 4. Start the engine.
        let settings = self.store.settings();
        let config = self.engine_config(profile, password, server_ip, &settings);
        let handle = self.engine.start(&config).await?;
        self.handle = Some(handle);

        // 5. Wait for the adapter, then let traffic onto it.
        let tunnel = self.await_tunnel().await?;
        // The engine has read its configuration, so the copy on disk — the
        // one place the password exists in the clear — is no longer needed.
        if let Some(handle) = self.handle.as_mut() {
            handle.forget_config();
        }
        self.tunnel = Some(tunnel.clone());
        self.engage_lockdown(Some(tunnel.luid))
            .context("не удалось разрешить туннель")?;

        self.last_counters = None;
        self.stats = TrafficStats::default();
        Ok(())
    }

    /// Turns the profile's host into a literal, remembering the answer.
    fn resolve_server(&mut self, profile: &ProxyProfile) -> Result<IpAddr> {
        if let Ok(ip) = profile.host.parse::<IpAddr>() {
            return Ok(ip);
        }

        match resolve_host(&profile.host, profile.port) {
            Ok(ip) => {
                let mut state = self.store.state();
                state
                    .resolved_hosts
                    .insert(profile.id.clone(), ip.to_string());
                if let Err(e) = self.store.save_state(&state) {
                    tracing::warn!(error = %e, "не удалось запомнить адрес сервера");
                }
                Ok(ip)
            }
            Err(e) => {
                let remembered = self
                    .store
                    .state()
                    .resolved_hosts
                    .get(&profile.id)
                    .and_then(|text| text.parse::<IpAddr>().ok());
                match remembered {
                    Some(ip) => {
                        tracing::warn!(
                            host = %profile.host,
                            %ip,
                            "имя не разрешилось, беру адрес из прошлого подключения"
                        );
                        Ok(ip)
                    }
                    None => Err(e).with_context(|| {
                        format!(
                            "адрес {} не разрешается, а прежнего адреса не сохранено.                              В строгом режиме DNS заблокирован до подключения —                              укажите в профиле IP-адрес вместо имени.",
                            profile.host
                        )
                    }),
                }
            }
        }
    }

    fn engine_config(
        &self,
        profile: &ProxyProfile,
        password: Option<&Secret>,
        server_ip: IpAddr,
        settings: &Settings,
    ) -> EngineConfig {
        let paths = self.engine.paths();
        EngineConfig {
            profile: profile.clone(),
            password: password.cloned(),
            resolved_server: server_ip,
            dns_servers: vec![
                "1.1.1.1".parse().unwrap(),
                "9.9.9.9".parse().unwrap(),
            ],
            ipv6: matches!(settings.ipv6_mode, proxy_core::Ipv6Mode::Tunnel),
            log_path: paths.log(),
            cache_path: paths.cache(),
        }
    }

    async fn await_tunnel(&mut self) -> Result<InterfaceInfo> {
        let deadline = Instant::now() + TUN_WAIT;
        while Instant::now() < deadline {
            if let Some(handle) = self.handle.as_mut() {
                if !handle.is_alive() {
                    let code = handle.exit_code();
                    return Err(anyhow!(
                        "сетевое ядро завершилось (код {}); журнал: {}",
                        code.map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
                        self.engine.paths().log().display()
                    ));
                }
            }
            if let Ok(Some(found)) = self.platform.find_interface(TUN_INTERFACE_NAME) {
                return Ok(found);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Err(anyhow!(
            "интерфейс туннеля не появился за {} с",
            TUN_WAIT.as_secs()
        ))
    }

    // ── Disconnecting ───────────────────────────────────────────────────────

    async fn do_disconnect(&mut self) -> Result<()> {
        self.machine.apply(Transition::Disconnect)?;
        self.publish();

        self.teardown_engine().await;
        self.attempt = 0;
        self.retry_at = None;
        self.connected_since = None;
        self.last_probe_at = None;
        self.last_ip_lookup = None;
        self.stats = TrafficStats::default();
        self.public_ip = None;

        let strict = self.store.settings().strict_kill_switch;
        if strict {
            // Strict mode: disconnecting does not open the machine. The
            // lockdown is rebuilt without the tunnel exception.
            self.engage_lockdown(None)
                .context("не удалось сохранить блокировку после отключения")?;
            self.persist(true);
        } else {
            self.platform
                .release_lockdown()
                .context("не удалось снять блокировку")?;
            self.lockdown_cache = None;
            self.persist(false);
        }

        self.machine.apply(Transition::TeardownComplete)?;
        tracing::info!(strict, "отключено");
        Ok(())
    }

    /// Deliberate, explicit removal of the lockdown.
    async fn do_release(&mut self) -> Result<()> {
        if !matches!(
            self.machine.state(),
            ConnectionState::Disconnected | ConnectionState::Failed { .. }
        ) {
            self.teardown_engine().await;
            // Walk the machine to a resting state so that the firewall and
            // the state it is derived from cannot disagree afterwards.
            let _ = self.machine.apply(Transition::Disconnect);
            let _ = self.machine.apply(Transition::TeardownComplete);
        }
        self.platform
            .release_lockdown()
            .context("не удалось снять блокировку")?;
        self.lockdown_cache = None;
        self.persist(false);
        tracing::warn!("блокировка снята по явной команде пользователя");
        Ok(())
    }

    async fn teardown_engine(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.stop().await;
        }
        self.tunnel = None;
    }

    // ── The periodic tick ───────────────────────────────────────────────────

    async fn tick(&mut self) {
        self.refresh_stats();

        match self.machine.state().clone() {
            ConnectionState::Connected => {
                self.check_health().await;
                // Not part of the health check: that one first runs a whole
                // interval after connecting, and the dashboard would show a
                // dash where the address belongs for all of that time. Asked
                // again here because the check may just have lost the tunnel.
                if matches!(self.machine.state(), ConnectionState::Connected) {
                    self.refresh_public_ip().await;
                }
            }
            ConnectionState::Reconnecting { .. } => self.maybe_retry().await,
            _ => {}
        }
    }

    async fn check_health(&mut self) {
        let settings = self.store.settings();
        let interval = Duration::from_secs(settings.health_interval_secs as u64);

        // Cheap checks every tick; the network probe only on the interval.
        let engine_dead = self
            .handle
            .as_mut()
            .map(|h| !h.is_alive())
            .unwrap_or(true);
        let tunnel_gone = self
            .platform
            .find_interface(TUN_INTERFACE_NAME)
            .map(|found| found.is_none())
            .unwrap_or(false);

        if engine_dead || tunnel_gone {
            let reason = if engine_dead {
                "сетевое ядро остановилось"
            } else {
                "интерфейс туннеля исчез"
            };
            self.on_tunnel_lost(reason).await;
            return;
        }

        let due = match self.last_probe_at {
            Some(last) => last.elapsed() >= interval,
            None => true,
        };
        if !due {
            return;
        }
        // Stamped before the probe, not after: a probe that takes eight
        // seconds must not push the next one eight seconds further out.
        self.last_probe_at = Some(Instant::now());

        let Some(profile) = self.active.clone() else {
            return;
        };
        let password = self.store.password(&profile.id).ok().flatten();
        match health::probe(&profile, password.as_ref(), PROBE_TIMEOUT).await {
            Ok(_) => {
                self.last_error = None;
            }
            Err(e) if e.is_transient() => {
                self.on_tunnel_lost(&format!("прокси не отвечает: {e}")).await;
            }
            Err(e) => {
                // A permanent error, a wrong password for instance. Retrying
                // will not help and may get the address blocked at the far
                // end, so stop and say why — with the lockdown still on.
                self.teardown_engine().await;
                let _ = self.machine.apply(Transition::GiveUp(e.to_string()));
                self.last_error = Some(e.to_string());
                self.persist(true);
            }
        }
    }

    async fn on_tunnel_lost(&mut self, reason: &str) {
        tracing::warn!(reason, "туннель потерян");
        self.last_error = Some(reason.to_string());
        // The address seen before the loss says nothing about the one seen
        // after reconnecting, so it is forgotten rather than shown stale.
        self.public_ip = None;
        self.last_ip_lookup = None;
        self.teardown_engine().await;

        // The lockdown is rebuilt without the tunnel exception, closing the
        // hole the now-dead adapter used to occupy. It is never lifted here.
        if let Err(e) = self.engage_lockdown(None) {
            tracing::error!(error = %e, "не удалось переустановить блокировку");
        }

        let settings = self.store.settings();
        if !settings.auto_reconnect {
            let _ = self.machine.apply(Transition::GiveUp(reason.to_string()));
            return;
        }

        self.attempt = self.attempt.saturating_add(1);
        if settings.retries_exhausted(self.attempt) {
            let _ = self.machine.apply(Transition::GiveUp(format!(
                "{reason}; попытки исчерпаны"
            )));
            return;
        }
        let _ = self.machine.apply(Transition::RetryAttempt(self.attempt));
        self.retry_at = Some(Instant::now() + settings.backoff_for(self.attempt));
    }

    async fn maybe_retry(&mut self) {
        let Some(due) = self.retry_at else { return };
        if Instant::now() < due {
            return;
        }
        self.retry_at = None;

        let Some(profile) = self.active.clone() else {
            return;
        };
        let password = self.store.password(&profile.id).ok().flatten();
        tracing::info!(attempt = self.attempt, "попытка переподключения");

        match self.bring_up(&profile, password.as_ref()).await {
            Ok(()) => {
                let _ = self.machine.apply(Transition::HealthConfirmed);
                self.connected_since = Some(now_ms());
                self.last_probe_at = Some(Instant::now());
                self.attempt = 0;
                self.last_error = None;
                tracing::info!("переподключено");
            }
            Err(e) => {
                self.teardown_engine().await;
                let _ = self.engage_lockdown(None);
                self.last_error = Some(e.to_string());

                let settings = self.store.settings();
                self.attempt = self.attempt.saturating_add(1);
                if settings.retries_exhausted(self.attempt) || !is_transient(&e) {
                    let _ = self.machine.apply(Transition::GiveUp(e.to_string()));
                } else {
                    let _ = self.machine.apply(Transition::RetryAttempt(self.attempt));
                    self.retry_at = Some(Instant::now() + settings.backoff_for(self.attempt));
                }
            }
        }
    }

    /// Asks the internet which address it sees, while the tunnel is up.
    ///
    /// Goes through the tunnel by construction: the lockdown leaves no other
    /// way out. Tried again only after a pause if it fails, and cleared on
    /// disconnect so a stale address is never shown as current.
    async fn refresh_public_ip(&mut self) {
        const RETRY_AFTER: Duration = Duration::from_secs(10);
        if self.public_ip.is_some() {
            return;
        }
        if let Some(last) = self.last_ip_lookup {
            if last.elapsed() < RETRY_AFTER {
                return;
            }
        }
        self.last_ip_lookup = Some(Instant::now());

        match health::public_ip_direct(Duration::from_secs(5)).await {
            Ok(ip) => self.public_ip = Some(ip.to_string()),
            Err(e) => tracing::debug!(error = %e, "внешний адрес узнать не удалось"),
        }
    }

    fn refresh_stats(&mut self) {
        let Some(tunnel) = self.tunnel.clone() else {
            self.stats = TrafficStats {
                connected_since_ms: self.connected_since,
                ..TrafficStats::default()
            };
            return;
        };
        let Ok((rx, tx)) = self.platform.interface_counters(&tunnel) else {
            return;
        };

        let now = Instant::now();
        if let Some((prev_rx, prev_tx, at)) = self.last_counters {
            let seconds = now.duration_since(at).as_secs_f64().max(0.001);
            self.stats.downlink_bps = ((rx.saturating_sub(prev_rx)) as f64 / seconds) as u64;
            self.stats.uplink_bps = ((tx.saturating_sub(prev_tx)) as f64 / seconds) as u64;
        }
        self.last_counters = Some((rx, tx, now));
        self.stats.downlink_bytes = rx;
        self.stats.uplink_bytes = tx;
        self.stats.connected_since_ms = self.connected_since;
    }

    // ── Firewall ────────────────────────────────────────────────────────────

    /// Builds and applies the rule set for the current settings.
    ///
    /// Always goes through here, never straight to the platform layer, so
    /// that the exception list cannot drift between call sites.
    fn engage_lockdown(&mut self, tunnel_luid: Option<u64>) -> Result<()> {
        let settings = self.store.settings();
        let mut bootstrap = Vec::new();

        if let (Some(profile), Some(ip)) = (self.active.as_ref(), self.server_ip) {
            // The engine, reaching the proxy. Without this nothing can ever
            // connect.
            bootstrap.push(BootstrapAllow {
                app_path: self.engine.paths().binary(),
                remote_ip: ip,
                remote_port: profile.port,
                protocol: Protocol::Tcp,
            });
            // The service itself, for the health probe. Same address, same
            // port, and pinned to our own executable.
            if let Ok(own) = std::env::current_exe() {
                bootstrap.push(BootstrapAllow {
                    app_path: own,
                    remote_ip: ip,
                    remote_port: profile.port,
                    protocol: Protocol::Tcp,
                });
            }
        }

        let policy = LockdownPolicy {
            tunnel_interface_luid: tunnel_luid,
            bootstrap,
            allow_lan: settings.allow_lan,
            allow_dhcp: true,
            block_ipv6: matches!(settings.ipv6_mode, proxy_core::Ipv6Mode::Block),
            block_plain_dns: settings.dns_protection,
            // Boot-time filters only in strict mode: they survive a reboot,
            // and a machine that boots with no network and no explanation is
            // only acceptable when that is exactly what was asked for.
            boot_time: settings.strict_kill_switch,
        };

        self.platform.engage_lockdown(&policy)?;
        self.lockdown_cache = None;
        self.persist(true);
        Ok(())
    }

    fn persist(&self, lockdown_wanted: bool) {
        // Read first: the remembered addresses live in the same file and
        // must survive a status write.
        let state = PersistedState {
            resolved_hosts: self.store.state().resolved_hosts,
            lockdown_wanted,
            active_profile: self.active.as_ref().map(|p| p.id.clone()),
            connect_wanted: !matches!(
                self.machine.state(),
                ConnectionState::Disconnected | ConnectionState::Disconnecting
            ),
        };
        if let Err(e) = self.store.save_state(&state) {
            tracing::error!(error = %e, "не удалось сохранить состояние");
        }
    }

    // ── Status ──────────────────────────────────────────────────────────────

    /// Firewall state, re-read at most this often.
    ///
    /// Short enough that a change made by something else — `unlock.ps1`, say,
    /// or a person with `netsh` — shows up almost at once.
    const LOCKDOWN_CACHE_TTL: Duration = Duration::from_secs(3);

    fn lockdown_state_cached(&mut self) -> Option<LockdownState> {
        if let Some((state, taken)) = &self.lockdown_cache {
            if taken.elapsed() < Self::LOCKDOWN_CACHE_TTL {
                return Some(state.clone());
            }
        }
        match self.platform.lockdown_state() {
            Ok(state) => {
                self.lockdown_cache = Some((state.clone(), Instant::now()));
                Some(state)
            }
            Err(e) => {
                tracing::debug!(error = %e, "состояние блокировки не прочитано");
                self.lockdown_cache = None;
                None
            }
        }
    }

    fn publish(&mut self) {
        let settings = self.store.settings();
        let lockdown = self.lockdown_state_cached();

        let snapshot = StatusSnapshot {
            state: ConnectionStateDto::from(self.machine.state()),
            active_profile: self.active.clone(),
            public_ip: self.public_ip.clone(),
            update_available: None,
            server_ip: match self.machine.state() {
                ConnectionState::Disconnected => None,
                _ => self.server_ip.map(|ip| ip.to_string()),
            },
            lockdown_active: lockdown.as_ref().map(|s| s.active).unwrap_or(false),
            lockdown_filter_count: lockdown.as_ref().map(|s| s.filter_count).unwrap_or(0),
            strict_kill_switch: settings.strict_kill_switch,
            dns_protected: settings.dns_protection,
            ipv6_blocked: matches!(settings.ipv6_mode, proxy_core::Ipv6Mode::Block),
            tunnel_up: self.tunnel.is_some(),
            stats: self.stats,
            last_error: self.last_error.clone(),
            reconnect_attempt: self.attempt,
        };
        let _ = self.status_tx.send(snapshot);
    }
}

fn is_transient(error: &anyhow::Error) -> bool {
    // Engine errors carry the answer; anything else is treated as worth one
    // more try, because giving up is the more expensive mistake here.
    match error.downcast_ref::<proxy_engine::EngineError>() {
        Some(e) => e.is_transient(),
        None => true,
    }
}

fn resolve_host(host: &str, port: u16) -> Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("имя {host} не разрешается"))?;
    // Prefer IPv4: the lockdown blocks IPv6 by default, and a proxy reached
    // over IPv6 would be unreachable the moment protection turns on.
    let addrs: Vec<_> = addrs.by_ref().collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .map(|a| a.ip())
        .ok_or_else(|| anyhow!("имя {host} ни во что не разрешилось"))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Where the service keeps its files.
pub fn data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("proxyapp")
}

/// Where the engine and its companions live: next to the service binary.
///
/// `PROXYAPP_VENDOR_DIR` overrides it, which is how a development build run
/// out of `target\debug` finds the binaries in the source tree instead of
/// needing a copy beside every build artefact.
pub fn vendor_dir() -> PathBuf {
    if let Some(custom) = std::env::var_os("PROXYAPP_VENDOR_DIR") {
        return PathBuf::from(custom);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("vendor")))
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\proxyapp\vendor"))
}

pub fn engine_paths() -> EnginePaths {
    EnginePaths {
        vendor_dir: vendor_dir(),
        work_dir: data_dir().join("engine"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_addresses_pass_through() {
        assert_eq!(
            resolve_host("203.0.113.10", 1080).unwrap().to_string(),
            "203.0.113.10"
        );
    }

    #[test]
    fn localhost_resolves() {
        let ip = resolve_host("localhost", 80).unwrap();
        assert!(ip.is_loopback());
    }

    #[test]
    fn a_name_that_does_not_exist_is_an_error_not_a_panic() {
        assert!(resolve_host("несуществующее-имя-для-теста.invalid", 80).is_err());
    }

    #[test]
    fn data_directory_is_under_program_data() {
        let dir = data_dir();
        assert!(dir.ends_with("proxyapp"));
    }
}
