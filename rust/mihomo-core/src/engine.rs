use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use parking_lot::Mutex;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::config::{self, Config, Mode, Proxy};
use crate::dial;
use crate::dns::FakeIpPool;
use crate::hy2::Hy2Client;
use crate::inbound;
use crate::rules;
use crate::tun::{self, TunHandle};
use crate::vmess;

pub type LogFn = Arc<dyn Fn(i32, &str) + Send + Sync>;
pub type ProtectFn = Arc<dyn Fn(i32) -> i32 + Send + Sync>;

#[derive(Clone, Default)]
pub struct Callbacks {
    pub log: Option<LogFn>,
    pub protect: Option<ProtectFn>,
}

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{0}")]
    Message(String),
}

impl From<config::ConfigError> for CoreError {
    fn from(value: config::ConfigError) -> Self {
        Self::Message(value.to_string())
    }
}

pub struct Core {
    inner: Mutex<CoreState>,
}

struct CoreState {
    home: Option<PathBuf>,
    callbacks: Callbacks,
    config: Option<Config>,
    mode: Mode,
    selections: HashMap<String, String>,
    runtime: Option<RuntimeHost>,
    tasks: Vec<JoinHandle<()>>,
    tun: Option<TunHandle>,
    engine: Option<Arc<Engine>>,
    last_error: String,
    started: bool,
}

struct RuntimeHost {
    handle: tokio::runtime::Handle,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RuntimeHost {
    fn start() -> Result<Self, CoreError> {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name("mihomo-runtime".into())
            .spawn(move || {
                let runtime = Runtime::new().expect("runtime");
                let _ = ready_tx.send(runtime.handle().clone());
                runtime.block_on(async move {
                    let _ = stop_rx.await;
                });
            })
            .map_err(|e| CoreError::Message(e.to_string()))?;
        let handle = ready_rx
            .recv()
            .map_err(|e| CoreError::Message(e.to_string()))?;
        Ok(Self {
            handle,
            stop: Some(stop_tx),
            thread: Some(thread),
        })
    }

    fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct Engine {
    config: Mutex<Config>,
    mode: Mutex<Mode>,
    selections: Mutex<HashMap<String, String>>,
    fake_ip: FakeIpPool,
    protect: Option<ProtectFn>,
    log: Option<LogFn>,
    hy2: Mutex<HashMap<String, Arc<Hy2Client>>>,
    runtime: Mutex<Option<tokio::runtime::Handle>>,
}

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl Core {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(CoreState {
                home: None,
                callbacks: Callbacks::default(),
                config: None,
                mode: Mode::Rule,
                selections: HashMap::new(),
                runtime: None,
                tasks: Vec::new(),
                tun: None,
                engine: None,
                last_error: String::new(),
                started: false,
            }),
        }
    }

    pub fn set_last_error(&self, message: String) {
        self.inner.lock().last_error = message;
    }

    pub fn last_error(&self) -> String {
        self.inner.lock().last_error.clone()
    }

    pub fn init(&self, home: String, callbacks: Callbacks) -> Result<(), CoreError> {
        let mut state = self.inner.lock();
        std::fs::create_dir_all(&home).map_err(|e| CoreError::Message(e.to_string()))?;
        state.home = Some(PathBuf::from(home));
        state.callbacks = callbacks;
        state.last_error.clear();
        Ok(())
    }

    pub fn load_config(&self, yaml: &str) -> Result<(), CoreError> {
        let mut state = self.inner.lock();
        if state.home.is_none() {
            return Err(CoreError::Message("core is not initialized".into()));
        }
        let parsed = config::parse(yaml)?;
        state.mode = parsed.mode;
        state.selections.clear();
        for (name, group) in &parsed.groups {
            state
                .selections
                .insert(name.clone(), group.proxies[0].clone());
        }
        state.config = Some(parsed);
        state.last_error.clear();
        Ok(())
    }

    pub fn start(&self) -> Result<(), CoreError> {
        let mut state = self.inner.lock();
        if state.started {
            return Err(CoreError::Message("core already started".into()));
        }
        let config = state
            .config
            .clone()
            .ok_or_else(|| CoreError::Message("config is not loaded".into()))?;
        let runtime = RuntimeHost::start()?;
        let engine = Arc::new(Engine::new(
            config.clone(),
            state.mode,
            state.selections.clone(),
            state.callbacks.clone(),
        )?);
        *engine.runtime.lock() = Some(runtime.handle.clone());
        let port = config.mixed_port;
        let engine_for_task = engine.clone();
        let task = runtime.handle.spawn(async move {
            if let Err(err) = inbound::serve_mixed(engine_for_task, port).await {
                eprintln!("mixed listener stopped: {err}");
            }
        });
        state.runtime = Some(runtime);
        state.tasks.push(task);
        state.engine = Some(engine);
        state.started = true;
        state.last_error.clear();
        Ok(())
    }

    pub fn stop(&self) -> Result<(), CoreError> {
        let mut state = self.inner.lock();
        if let Some(tun) = state.tun.take() {
            tun.stop();
        }
        for task in state.tasks.drain(..) {
            task.abort();
        }
        if let Some(runtime) = state.runtime.take() {
            runtime.stop();
        }
        state.engine = None;
        state.started = false;
        Ok(())
    }

    pub fn start_tun(&self, fd: i32, mtu: i32) -> Result<(), CoreError> {
        let mut state = self.inner.lock();
        if !state.started {
            return Err(CoreError::Message("core is not started".into()));
        }
        if fd < 0 {
            return Err(CoreError::Message("invalid tun fd".into()));
        }
        if let Some(tun) = state.tun.take() {
            tun.stop();
        }
        let engine = state
            .engine
            .clone()
            .ok_or_else(|| CoreError::Message("engine missing".into()))?;
        let handle = tun::start(engine, fd, mtu).map_err(CoreError::Message)?;
        state.tun = Some(handle);
        Ok(())
    }

    pub fn stop_tun(&self) -> Result<(), CoreError> {
        let mut state = self.inner.lock();
        if let Some(tun) = state.tun.take() {
            tun.stop();
        }
        Ok(())
    }

    pub fn set_mode(&self, mode: &str) -> Result<(), CoreError> {
        let mode = Mode::parse(mode)?;
        let mut state = self.inner.lock();
        state.mode = mode;
        if let Some(engine) = &state.engine {
            *engine.mode.lock() = mode;
        }
        Ok(())
    }

    pub fn select_proxy(&self, group: &str, name: &str) -> Result<(), CoreError> {
        let mut state = self.inner.lock();
        let config = state
            .config
            .as_ref()
            .ok_or_else(|| CoreError::Message("config is not loaded".into()))?;
        let group_cfg = config
            .groups
            .get(group)
            .ok_or_else(|| CoreError::Message(format!("unknown group {group}")))?;
        if !group_cfg.proxies.iter().any(|item| item == name) {
            return Err(CoreError::Message(format!(
                "proxy {name} is not in group {group}"
            )));
        }
        if !config.proxies.contains_key(name) && !config.groups.contains_key(name) {
            return Err(CoreError::Message(format!("unknown proxy {name}")));
        }
        state.selections.insert(group.to_string(), name.to_string());
        if let Some(engine) = &state.engine {
            engine
                .selections
                .lock()
                .insert(group.to_string(), name.to_string());
        }
        Ok(())
    }

    pub fn proxies_json(&self) -> Result<String, CoreError> {
        let state = self.inner.lock();
        let config = state
            .config
            .as_ref()
            .ok_or_else(|| CoreError::Message("config is not loaded".into()))?;
        let mut proxies = serde_json::Map::new();
        for name in config.proxies.keys() {
            proxies.insert(name.clone(), serde_json::json!({ "name": name }));
        }
        for (name, group) in &config.groups {
            let now = state
                .selections
                .get(name)
                .cloned()
                .unwrap_or_else(|| group.proxies[0].clone());
            proxies.insert(
                name.clone(),
                serde_json::json!({
                    "name": name,
                    "type": "select",
                    "now": now,
                    "all": group.proxies,
                }),
            );
        }
        serde_json::to_string(&serde_json::json!({
            "mode": state.mode.as_str(),
            "proxies": proxies,
        }))
        .map_err(|e| CoreError::Message(e.to_string()))
    }
}

impl Engine {
    fn new(
        config: Config,
        mode: Mode,
        selections: HashMap<String, String>,
        callbacks: Callbacks,
    ) -> Result<Self, CoreError> {
        let fake_ip = FakeIpPool::new(&config.dns.fake_ip_range).map_err(CoreError::Message)?;
        Ok(Self {
            config: Mutex::new(config),
            mode: Mutex::new(mode),
            selections: Mutex::new(selections),
            fake_ip,
            protect: callbacks.protect,
            log: callbacks.log,
            hy2: Mutex::new(HashMap::new()),
            runtime: Mutex::new(None),
        })
    }

    pub fn log(&self, level: i32, message: &str) {
        if let Some(log) = &self.log {
            log(level, message);
        }
    }

    pub fn runtime_handle(&self) -> Result<tokio::runtime::Handle, String> {
        self.runtime
            .lock()
            .clone()
            .ok_or_else(|| "runtime is not started".into())
    }

    pub fn fake_ip(&self, host: &str) -> Ipv4Addr {
        self.fake_ip.allocate(host)
    }

    pub fn resolve_host(&self, host: &str) -> String {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if let Some(name) = self.fake_ip.lookup_host(ip) {
                return name;
            }
        }
        host.to_string()
    }

    pub fn protect(&self) -> Option<ProtectFn> {
        self.protect.clone()
    }

    pub fn fake_ip_enabled(&self) -> bool {
        let config = self.config.lock();
        config.dns.fake_ip || config.dns.enable
    }

    pub async fn dial_tcp(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn ProxyStream>, String> {
        let host = self.resolve_host(host);
        let target = self.choose_target(&host, port).await?;
        self.log(1, &format!("dial {host}:{port} via {target}"));
        self.dial_via(&target, &host, port).await
    }

    pub async fn route_proxy(&self, host: &str, port: u16) -> Result<(String, Proxy), String> {
        let host = self.resolve_host(host);
        let target = self.choose_target(&host, port).await?;
        let proxy = self
            .config
            .lock()
            .proxies
            .get(&target)
            .cloned()
            .ok_or_else(|| format!("unknown outbound {target}"))?;
        Ok((host, proxy))
    }

    pub fn hy2_client(&self, cfg: &crate::config::Hy2Config) -> Arc<Hy2Client> {
        let mut map = self.hy2.lock();
        map.entry(cfg.name.clone())
            .or_insert_with(|| Arc::new(Hy2Client::new(cfg.clone(), self.protect.clone())))
            .clone()
    }

    async fn choose_target(&self, host: &str, _port: u16) -> Result<String, String> {
        let mode = *self.mode.lock();
        let selected = match mode {
            Mode::Direct => "DIRECT".to_string(),
            Mode::Global => {
                let config = self.config.lock();
                self.selections
                    .lock()
                    .get("GLOBAL")
                    .cloned()
                    .or_else(|| config.groups.keys().next().cloned())
                    .unwrap_or_else(|| "DIRECT".into())
            }
            Mode::Rule => {
                let rules = self.config.lock().rules.clone();
                let ip = self.rule_ip(host, &rules).await;
                rules::lookup(&rules, host, ip).to_string()
            }
        };
        let config = self.config.lock().clone();
        self.resolve_group(&config, &selected)
    }

    async fn rule_ip(&self, host: &str, rules: &[rules::Rule]) -> Option<std::net::IpAddr> {
        if let Ok(ip) = host.parse() {
            return Some(ip);
        }
        if !rules.iter().any(|rule| matches!(rule, rules::Rule::IpCidr { .. })) {
            return None;
        }
        dial::resolve(host, 0).await.ok().map(|addr| addr.ip())
    }

    fn resolve_group(&self, config: &Config, name: &str) -> Result<String, String> {
        let mut current = name.to_string();
        for _ in 0..8 {
            if let Some(group) = config.groups.get(&current) {
                let chosen = self
                    .selections
                    .lock()
                    .get(&current)
                    .cloned()
                    .unwrap_or_else(|| group.proxies[0].clone());
                current = chosen;
                continue;
            }
            if config.proxies.contains_key(&current) {
                return Ok(current);
            }
            return Err(format!("unknown outbound {current}"));
        }
        Err("proxy group cycle".into())
    }

    async fn dial_via(
        &self,
        target: &str,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn ProxyStream>, String> {
        let proxy = self
            .config
            .lock()
            .proxies
            .get(target)
            .cloned()
            .ok_or_else(|| format!("unknown outbound {target}"))?;
        match proxy {
            Proxy::Direct => {
                let addrs = dial::resolve_all(host, port)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut last = "direct connect failed".to_string();
                for addr in addrs {
                    match dial::connect_tcp(addr, &self.protect).await {
                        Ok(stream) => return Ok(Box::new(stream)),
                        Err(err) => last = err.to_string(),
                    }
                }
                Err(last)
            }
            Proxy::Reject => Err("rejected by rule".into()),
            Proxy::Vmess(cfg) => {
                let stream = vmess::connect(&cfg, host, port, &self.protect).await?;
                Ok(Box::new(stream))
            }
            Proxy::Hysteria2(cfg) => {
                let client = self.hy2_client(&cfg);
                let stream = client.dial_tcp(host, port).await?;
                Ok(Box::new(stream))
            }
        }
    }
}

pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ProxyStream for T {}
