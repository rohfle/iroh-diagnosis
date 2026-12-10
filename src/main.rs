use std::{
    collections::HashSet,
    error::Error,
    fmt::Write as _,
    io::{IsTerminal, Write as _},
    path::{Path, PathBuf},
    str::FromStr,
    sync::LazyLock,
    time::{Duration, Instant},
};

use bytes::Bytes;
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, Watcher,
    endpoint::{
        AfterHandshakeOutcome, BeforeConnectOutcome, Closed, Connection, EndpointHooks,
        PathEvent, PathId, PathStats, QuicTransportConfig, presets,
    },
};
use iroh_tickets::endpoint::EndpointTicket;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    sync::{mpsc, watch},
};
use tracing::{debug, info, warn};

const ALPN: &[u8] = b"irohdiag/chat/0";

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Chat over iroh with verbose diagnostics about discovery, relay, and QUIC paths.
#[derive(Debug, Parser)]
#[command(name = "irohdiag", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,

    /// tracing filter, e.g. "trace" or "iroh=trace,noq=debug" (overrides RUST_LOG)
    #[arg(long, global = true)]
    log: Option<String>,

    /// -v: iroh debug logs, -vv: full trace (ignored if --log or RUST_LOG is set)
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,

    /// seconds between QUIC path/connection stat dumps; 0 (default) disables them
    #[arg(long, global = true, default_value_t = 0)]
    stats_interval: u64,

    /// write packet-level qlog traces into this directory (view with qvis)
    #[arg(long, global = true, value_name = "DIR")]
    qlog: Option<std::path::PathBuf>,

    /// disable relays; only direct IP paths can be used
    #[arg(long, global = true)]
    no_relay: bool,

    /// custom relay URL, repeatable; replaces the n0 default relays
    #[arg(long, global = true, value_name = "URL")]
    relay: Vec<RelayUrl>,

    /// seconds to wait for a home relay before printing the ticket anyway
    #[arg(long, global = true, default_value_t = 20)]
    online_timeout: u64,

    /// require a selected direct IP path before chatting; close instead of falling back to relay
    #[arg(long, global = true)]
    direct_only: bool,

    /// seconds to wait for a direct path in --direct-only mode
    #[arg(long, global = true, default_value_t = 20)]
    direct_timeout: u64,

    /// ticket file: host writes it, join reads it
    #[arg(long, global = true, value_name = "PATH")]
    ticket_file: Option<PathBuf>,

    /// application keepalive: send a QUIC datagram every N seconds while chatting; 0 disables
    #[arg(long, global = true, default_value_t = 10)]
    keepalive: u64,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Host a chat and print the ticket the joining side needs
    Host,
    /// Join a host using its ticket
    Join {
        /// ticket printed by the host (alternative to --ticket-file)
        ticket: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_tracing(&cli);
    if let Err(err) = run(cli).await {
        eprintln!("fatal: {err:#}");
        std::process::exit(1);
    }
    // run() has already awaited Endpoint::close. Exit directly so a pending
    // blocking stdin read cannot stall the runtime shutdown on Ctrl-C/Ctrl-D.
    std::process::exit(0);
}

async fn run(cli: Cli) -> Result<(), Box<dyn Error>> {
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    info!(target: "irohdiag", "session start unix_ms={unix_ms} (log times are +seconds from this point)");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stdin = spawn_stdin(shutdown_tx.clone());
    let endpoint = build_endpoint(&cli).await?;
    spawn_endpoint_diagnostics(&endpoint);
    spawn_signal_handler(shutdown_tx);

    match &cli.cmd {
        Cmd::Host => run_host(&cli, endpoint, stdin, shutdown_rx).await,
        Cmd::Join { ticket } => {
            run_join(&cli, endpoint, ticket.as_deref(), stdin, shutdown_rx).await
        }
    }
}

fn spawn_signal_handler(shutdown: watch::Sender<bool>) {
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!();
            info!(target: "irohdiag", "ctrl-c: shutting down");
            let _ = shutdown.send(true);
        }
    });
}

fn init_tracing(cli: &Cli) {
    let _ = &*START;
    let default_filter = match cli.verbose {
        0 => "warn,irohdiag=info",
        1 => "info,iroh=debug,iroh_relay=debug",
        2 => "debug,iroh=trace,iroh_relay=trace,noq=debug",
        _ => "trace",
    };
    let filter = cli
        .log
        .clone()
        .or_else(|| std::env::var("RUST_LOG").ok())
        .unwrap_or_else(|| default_filter.to_string());
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_timer(Uptime)
        .with_writer(std::io::stderr)
        .init();
}

struct Uptime;

impl tracing_subscriber::fmt::time::FormatTime for Uptime {
    fn format_time(
        &self,
        w: &mut tracing_subscriber::fmt::format::Writer<'_>,
    ) -> std::fmt::Result {
        write!(w, "+{:>9.3}s", START.elapsed().as_secs_f64())
    }
}

async fn build_endpoint(cli: &Cli) -> Result<Endpoint, Box<dyn Error>> {
    let mut builder = Endpoint::builder(presets::N0)
        .alpns(vec![ALPN.to_vec()])
        .hooks(DiagHooks);

    if let Some(dir) = &cli.qlog {
        std::fs::create_dir_all(dir)?;
        builder = builder
            .transport_config(QuicTransportConfig::builder().qlog_from_path(dir, "irohdiag").build());
        info!(target: "irohdiag", "qlog enabled: {}", dir.display());
    }
    if cli.no_relay {
        builder = builder.relay_mode(RelayMode::Disabled);
        info!(target: "irohdiag", "relay mode: disabled (direct IP paths only)");
    } else if !cli.relay.is_empty() {
        builder = builder.relay_mode(RelayMode::Custom(RelayMap::from_iter(
            cli.relay.iter().cloned(),
        )));
        info!(target: "irohdiag", "relay mode: custom {:?}", cli.relay);
    } else {
        info!(target: "irohdiag", "relay mode: n0 defaults");
    }

    let endpoint = builder.bind().await?;
    Ok(endpoint)
}

fn log_endpoint(role: &str, ep: &Endpoint) {
    let addr = ep.addr();
    info!(target: "irohdiag", "[{role}] endpoint bound");
    info!(target: "irohdiag", "[{role}] endpoint id: {}", ep.id());
    info!(
        target: "irohdiag",
        "[{role}] bound sockets: {:?}",
        ep.bound_sockets()
    );
    log_addr(role, "initial", &addr);
    info!(
        target: "irohdiag",
        "[{role}] ALPN: {}",
        String::from_utf8_lossy(ALPN)
    );
}

fn log_addr(role: &str, label: &str, addr: &EndpointAddr) {
    info!(
        target: "irohdiag",
        "[{role}] {label} addr: id={} direct={:?} relay={:?}",
        addr.id,
        addr.ip_addrs().collect::<Vec<_>>(),
        addr.relay_urls().collect::<Vec<_>>()
    );
}

fn spawn_endpoint_diagnostics(ep: &Endpoint) {
    let mut addrs = ep.watch_addr();
    tokio::spawn(async move {
        let mut last = addrs.get();
        loop {
            match addrs.updated().await {
                Ok(addr) => {
                    if addr != last {
                        log_addr("endpoint", "address change", &addr);
                        last = addr;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut relays = ep.home_relay_status();
    tokio::spawn(async move {
        let mut last = None;
        loop {
            let rendered = render_relays(&relays.get());
            if last.as_deref() != Some(rendered.as_str()) {
                info!(target: "irohdiag", "home relay status:\n{rendered}");
                last = Some(rendered);
            }
            if relays.updated().await.is_err() {
                break;
            }
        }
    });

    let mut net_report = ep.net_report();
    tokio::spawn(async move {
        let mut last = None;
        loop {
            if let Some(report) = net_report.get() {
                let rendered = render_net_report(&report);
                if last.as_deref() != Some(rendered.as_str()) {
                    info!(target: "irohdiag", "network report:\n{rendered}");
                    last = Some(rendered);
                }
            }
            if net_report.updated().await.is_err() {
                break;
            }
        }
    });
}

fn render_relays(list: &[iroh::endpoint::RelayStatus]) -> String {
    if list.is_empty() {
        return "  no home relay selected yet (configured relays are connecting or none configured)"
            .to_string();
    }
    let mut out = String::new();
    for status in list {
        let _ = writeln!(
            out,
            "  {} connected={} protocol_incompatible={} auth_denied={:?} last_error={}",
            status.url(),
            status.is_connected(),
            status.is_protocol_incompatible(),
            status.auth_denied_reason(),
            status
                .last_error()
                .map(|e| format!("{e:#}"))
                .unwrap_or_else(|| "none".into())
        );
    }
    out.trim_end().to_string()
}

fn render_net_report(report: &iroh::unstable_net_report::NetReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "  udp_v4={} udp_v6={} captive_portal={:?}",
        report.udp_v4, report.udp_v6, report.captive_portal
    );
    let _ = writeln!(
        out,
        "  public v4={:?} public v6={:?} mapping_varies_by_dest={:?}",
        report.global_v4,
        report.global_v6,
        report.mapping_varies_by_dest()
    );
    let _ = writeln!(
        out,
        "  preferred_relay={:?} relay_latency={:?}",
        report.preferred_relay, report.relay_latency
    );
    out.trim_end().to_string()
}

enum HostNext {
    Incoming(iroh::endpoint::Incoming),
    Conn(Connection),
    Shutdown,
}

async fn run_host(
    cli: &Cli,
    endpoint: Endpoint,
    mut stdin: mpsc::UnboundedReceiver<String>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    log_endpoint("host", &endpoint);

    if cli.no_relay {
        info!(target: "irohdiag", "relays disabled; skipping online wait, direct addresses only");
    } else {
        let online = tokio::time::timeout(Duration::from_secs(cli.online_timeout), endpoint.online());
        tokio::select! {
            _ = shutdown.changed() => {
                info!(target: "irohdiag", "shutdown during startup");
                endpoint.close().await;
                return Ok(());
            }
            result = online => match result {
                Ok(()) => info!(target: "irohdiag", "host is online: home relay connected"),
                Err(_) => warn!(
                    target: "irohdiag",
                    "host not online after {}s; printing a ticket without a confirmed relay",
                    cli.online_timeout
                ),
            }
        }
    }

    let addr = endpoint.addr();
    let ticket = EndpointTicket::new(addr.clone());
    info!(
        target: "irohdiag",
        "HOST READY\n  endpoint id: {}\n  direct addrs: {:?}\n  relays: {:?}\n  ticket:\n{}",
        endpoint.id(),
        addr.ip_addrs().collect::<Vec<_>>(),
        addr.relay_urls().collect::<Vec<_>>(),
        ticket
    );
    if let Some(path) = &cli.ticket_file {
        if let Err(err) = write_ticket_file(path, &ticket) {
            warn!(target: "irohdiag", "cannot write ticket file {}: {err}", path.display());
            endpoint.close().await;
            return Err(format!("cannot write ticket file {}: {err}", path.display()).into());
        }
        info!(target: "irohdiag", "ticket written to {}", path.display());
    }
    info!(target: "irohdiag", "waiting for an incoming connection");

    // Handshakes run in their own tasks so a stale relay leg from a previous
    // connect can't block accepting the next peer until its 30s timeout.
    let (conn_tx, mut conn_rx) = mpsc::channel::<Connection>(8);
    loop {
        if *shutdown.borrow() {
            info!(target: "irohdiag", "shutdown requested; stopping accept loop");
            break;
        }
        let next = tokio::select! {
            _ = shutdown.changed() => HostNext::Shutdown,
            maybe_conn = conn_rx.recv() => match maybe_conn {
                Some(conn) => HostNext::Conn(conn),
                None => HostNext::Shutdown,
            },
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => HostNext::Incoming(incoming),
                None => HostNext::Shutdown,
            },
        };

        match next {
            HostNext::Shutdown => {
                info!(target: "irohdiag", "shutdown requested; stopping accept loop");
                break;
            }
            HostNext::Incoming(incoming) => {
                let remote = incoming.remote_addr();
                info!(target: "irohdiag", "incoming connection attempt from {remote:?}");
                let tx = conn_tx.clone();
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(conn) => {
                            info!(
                                target: "irohdiag",
                                "handshake complete with {} (remote path {remote:?})",
                                conn.remote_id().fmt_short()
                            );
                            let _ = tx.send(conn).await;
                        }
                        Err(err) => info!(
                            target: "irohdiag",
                            "incoming handshake from {remote:?} ended: {err:#}"
                        ),
                    }
                });
            }
            HostNext::Conn(conn) => {
                if cli.direct_only && !require_direct(cli, &conn).await {
                    conn.close(1u32.into(), b"no direct path");
                    continue;
                }
                run_chat(
                    conn,
                    false,
                    "host",
                    cli.stats_interval,
                    cli.keepalive,
                    cli.direct_only,
                    &mut stdin,
                    &mut shutdown,
                )
                .await;
                info!(target: "irohdiag", "chat ended; accepting another connection");
            }
        }
    }
    endpoint.close().await;
    Ok(())
}

async fn run_join(
    cli: &Cli,
    endpoint: Endpoint,
    ticket_arg: Option<&str>,
    mut stdin: mpsc::UnboundedReceiver<String>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Box<dyn Error>> {
    log_endpoint("join", &endpoint);

    let (ticket_text, source) = if let Some(path) = &cli.ticket_file {
        match std::fs::read_to_string(path) {
            Ok(text) => (text, format!("file {}", path.display())),
            Err(err) => {
                endpoint.close().await;
                return Err(format!("cannot read ticket file {}: {err}", path.display()).into());
            }
        }
    } else if let Some(ticket) = ticket_arg {
        (ticket.to_string(), "command-line argument".to_string())
    } else {
        endpoint.close().await;
        return Err("no ticket: pass it as an argument or use --ticket-file <PATH>".into());
    };
    info!(target: "irohdiag", "ticket source: {source}");
    let ticket = match EndpointTicket::from_str(ticket_text.trim()) {
        Ok(ticket) => ticket,
        Err(err) => {
            endpoint.close().await;
            return Err(format!("invalid ticket: {err:#}").into());
        }
    };
    let addr = ticket.endpoint_addr().clone();
    info!(
        target: "irohdiag",
        "ticket decoded: id={} direct={:?} relay={:?}",
        addr.id,
        addr.ip_addrs().collect::<Vec<_>>(),
        addr.relay_urls().collect::<Vec<_>>()
    );

    tokio::spawn(probe_address_lookup(endpoint.clone(), addr.id));

    let start = Instant::now();
    info!(target: "irohdiag", "connecting: QUIC handshake begins now");
    let conn = tokio::select! {
        _ = shutdown.changed() => {
            info!(target: "irohdiag", "shutdown while connecting");
            endpoint.close().await;
            return Ok(());
        }
        result = endpoint.connect(addr, ALPN) => match result {
            Ok(conn) => conn,
            Err(err) => {
                endpoint.close().await;
                return Err(format!(
                    "connect failed after {:?}: {err:#}",
                    start.elapsed()
                )
                .into());
            }
        },
    };
    info!(
        target: "irohdiag",
        "QUIC connection established after {:?} (handshake data available: {})",
        start.elapsed(),
        conn.handshake_data().is_some()
    );

    if cli.direct_only && !require_direct(cli, &conn).await {
        conn.close(1u32.into(), b"no direct path");
        endpoint.close().await;
        return Err("--direct-only: no direct path; refusing to chat over relay".into());
    }
    run_chat(
        conn,
        true,
        "join",
        cli.stats_interval,
        cli.keepalive,
        cli.direct_only,
        &mut stdin,
        &mut shutdown,
    )
    .await;
    endpoint.close().await;
    Ok(())
}


/// Waits until a direct IP path is selected, then arms a watchdog that closes the
/// connection if selection ever falls back to the relay. Returns false on timeout.
async fn require_direct(cli: &Cli, conn: &Connection) -> bool {
    let timeout = Duration::from_secs(cli.direct_timeout);
    let mut paths = conn.paths_stream();
    match tokio::time::timeout(
        timeout,
        paths.wait_any(|path| path.is_ip() && path.is_selected()),
    )
    .await
    {
        Ok(Some(path)) => {
            info!(
                target: "irohdiag",
                "--direct-only: direct path selected remote={} rtt={:.1}ms; relay is signaling/backup only",
                path.remote_addr(),
                path.rtt().as_secs_f64() * 1000.0
            );
            spawn_direct_watchdog(conn.clone());
            true
        }
        Ok(None) => {
            warn!(target: "irohdiag", "--direct-only: connection closed before a direct path was selected");
            false
        }
        Err(_) => {
            warn!(
                target: "irohdiag",
                "--direct-only: no direct path selected within {timeout:?}; refusing relay data"
            );
            false
        }
    }
}

fn spawn_direct_watchdog(conn: Connection) {
    let mut events = conn.path_events();
    tokio::spawn(async move {
        while let Some(event) = events.next().await {
            if let PathEvent::Selected { remote_addr, .. } = event {
                if remote_addr.is_relay() {
                    if conn.close_reason().is_some() {
                        break;
                    }
                    warn!(
                        target: "irohdiag",
                        "--direct-only: direct path lost, relay became selected; closing connection"
                    );
                    conn.close(1u32.into(), b"direct path lost");
                    break;
                }
            }
        }
    });
}

async fn probe_address_lookup(endpoint: Endpoint, id: EndpointId) {
    let services = match endpoint.address_lookup() {
        Ok(services) => services.clone(),
        Err(err) => {
            warn!(target: "irohdiag", "lookup probe unavailable: {err:#}");
            return;
        }
    };
    info!(
        target: "irohdiag",
        "lookup probe (diagnostic, separate from connect): {} service(s), resolving {}",
        services.len(),
        id.fmt_short()
    );
    let start = Instant::now();
    let mut stream = services.resolve(id);
    while let Some(event) = stream.next().await {
        match event {
            Ok(Ok(item)) => info!(
                target: "irohdiag",
                "lookup probe: +{:?} source={} addrs={:?} last_updated={:?}",
                start.elapsed(),
                item.provenance(),
                item.addrs().collect::<Vec<_>>(),
                item.last_updated()
            ),
            Ok(Err(err)) => {
                warn!(target: "irohdiag", "lookup probe: service error: {err:#}")
            }
            Err(err) => warn!(
                target: "irohdiag",
                "lookup probe: failed after {:?}: {err:#}",
                start.elapsed()
            ),
        }
    }
    info!(target: "irohdiag", "lookup probe: finished after {:?}", start.elapsed());
}

async fn run_chat(
    conn: Connection,
    initiator: bool,
    role: &'static str,
    stats_interval: u64,
    cli_keepalive: u64,
    direct_only: bool,
    stdin: &mut mpsc::UnboundedReceiver<String>,
    shutdown: &mut watch::Receiver<bool>,
) {
    spawn_connection_diagnostics(conn.clone(), role, stats_interval);

    let stream_start = Instant::now();
    let (mut send, recv) = if initiator {
        match conn.open_bi().await {
            Ok(pair) => pair,
            Err(err) => {
                warn!(target: "irohdiag", "failed to open chat stream: {err:#}");
                return;
            }
        }
    } else {
        match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(err) => {
                warn!(target: "irohdiag", "failed to accept chat stream: {err:#}");
                return;
            }
        }
    };
    info!(
        target: "irohdiag",
        "chat stream open after {:?}; type lines, Ctrl-D closes your send side",
        stream_start.elapsed()
    );
    match selected_path(&conn) {
        Some((true, label)) => warn!(
            target: "irohdiag",
            "DATA PATH = {label} -- application data is being relayed"
        ),
        Some((false, label)) => info!(
            target: "irohdiag",
            "DATA PATH = {label} -- application data goes direct, not over relay"
        ),
        None => info!(target: "irohdiag", "DATA PATH = none selected yet"),
    }
    if cli_keepalive > 0 {
        info!(
            target: "irohdiag",
            "application keepalive: QUIC datagram every {cli_keepalive}s"
        );
        spawn_datagram_keepalive(conn.clone(), cli_keepalive);
    }
    println!("--- connected. type a line and press Enter; Ctrl-D ends your side ---");
    prompt();

    let mut recv_lines = BufReader::new(recv).lines();
    let mut stdin_open = true;
    let mut peer_open = true;
    let mut graceful = false;
    let mut sent_total = 0u64;
    let mut sent_direct = 0u64;
    let mut sent_relay = 0u64;
    let mut recv_total = 0u64;

    loop {
        if !stdin_open && !peer_open {
            graceful = true;
            break;
        }
        tokio::select! {
            maybe_line = stdin.recv(), if stdin_open => match maybe_line {
                Some(line) => {
                    if direct_only && matches!(selected_path(&conn), Some((true, _))) {
                        warn!(
                            target: "irohdiag",
                            "--direct-only: selected path is relay; refusing to send and closing"
                        );
                        break;
                    }
                    if let Err(err) = send.write_all(format!("{line}\n").as_bytes()).await {
                        warn!(target: "irohdiag", "send failed: {err:#}");
                        break;
                    }
                    sent_total += 1;
                    match selected_path(&conn) {
                        Some((true, _)) => sent_relay += 1,
                        Some((false, _)) => sent_direct += 1,
                        None => {}
                    }
                    prompt();
                }
                None => {
                    stdin_open = false;
                    info!(target: "irohdiag", "stdin closed; finishing our send side (peer can still send)");
                    if let Err(err) = send.finish() {
                        warn!(target: "irohdiag", "finish failed: {err:#}");
                    }
                }
            },
            line = recv_lines.next_line(), if peer_open => match line {
                Ok(Some(line)) => {
                    recv_total += 1;
                    println!("\npeer> {line}");
                    prompt();
                }
                Ok(None) => {
                    peer_open = false;
                    info!(target: "irohdiag", "peer finished its send side; connection stays open for our messages (Ctrl-D to finish)");
                }
                Err(err) => {
                    if conn.close_reason().is_some() {
                        info!(target: "irohdiag", "receive stopped: connection is closing");
                    } else {
                        warn!(target: "irohdiag", "receive error: {err:#}");
                    }
                    break;
                }
            },
            closed = conn.closed() => {
                info!(target: "irohdiag", "connection closed while chatting: {closed:?}");
                break;
            }
            _ = shutdown.changed() => {
                info!(target: "irohdiag", "shutdown requested: finishing send side, then closing");
                let _ = send.finish();
                graceful = true;
                break;
            }
        }
    }

    if graceful {
        // Both send sides are finished; give the peer a moment to drain our last data.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let final_path = selected_path(&conn)
        .map(|(_, label)| label)
        .unwrap_or_else(|| "none selected".to_string());
    info!(
        target: "irohdiag",
        "[{role}] chat summary: sent {sent_total} message(s) ({sent_direct} direct, {sent_relay} relay), received {recv_total} message(s); final selected path: {final_path}"
    );
    conn.close(0u32.into(), b"irohdiag done");
    info!(target: "irohdiag", "[{role}] chat ended");
}

fn write_ticket_file(path: &Path, ticket: &EndpointTicket) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, format!("{ticket}\n"))?;
    std::fs::rename(&tmp, path)
}

fn spawn_datagram_keepalive(conn: Connection, every_secs: u64) {
    let drain = conn.clone();
    tokio::spawn(async move {
        while drain.read_datagram().await.is_ok() {}
    });

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(every_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(err) = conn.send_datagram(Bytes::from_static(b"k")) {
                        debug!(target: "irohdiag", "keepalive datagram failed: {err}");
                    }
                }
                _ = conn.closed() => break,
            }
        }
    });
}

fn spawn_stdin(shutdown: watch::Sender<bool>) -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    let interactive = std::io::stdin().is_terminal();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    if interactive {
                        eprintln!();
                        info!(target: "irohdiag", "stdin closed (ctrl-d): shutting down");
                        let _ = shutdown.send(true);
                    }
                    break;
                }
                Err(err) => {
                    warn!(target: "irohdiag", "stdin read error: {err}");
                    let _ = shutdown.send(true);
                    break;
                }
            }
        }
    });
    rx
}

fn prompt() {
    let mut out = std::io::stdout();
    let _ = write!(out, "you> ");
    let _ = out.flush();
}

fn spawn_connection_diagnostics(conn: Connection, role: &'static str, stats_interval: u64) {
    let mut selected: HashSet<PathId> = conn
        .paths()
        .iter()
        .filter(|path| path.is_selected())
        .map(|path| path.id())
        .collect();
    let mut events = conn.path_events();
    tokio::spawn(async move {
        while let Some(event) = events.next().await {
            log_path_event(role, &event, &mut selected);
        }
    });

    let every = Duration::from_secs(stats_interval);
    tokio::spawn(async move {
        let weak = conn.weak_handle();
        if every.is_zero() {
            log_closed(role, weak.closed().await);
            return;
        }
        let mut ticker = tokio::time::interval(every);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    info!(target: "irohdiag", "QUIC stats [{role}]\n{}", render_conn_stats(&conn));
                }
                closed = weak.closed() => {
                    log_closed(role, closed);
                    break;
                }
            }
        }
    });
}

fn log_path_event(role: &str, event: &PathEvent, selected: &mut HashSet<PathId>) {
    match event {
        PathEvent::Opened {
            id,
            remote_addr,
            local_addr,
            ..
        } => {
            // Probe paths to every advertised address are opened and discarded within
            // milliseconds during NAT traversal. Keep them at debug so they don't drown
            // the selected-path events.
            if remote_addr.is_relay() {
                info!(
                    target: "irohdiag",
                    "[{role}] path OPENED {id:?} relay backup remote={remote_addr} local={local_addr:?}",
                )
            } else {
                debug!(
                    target: "irohdiag",
                    "[{role}] candidate IP path OPENED {id:?} remote={remote_addr} local={local_addr:?}",
                )
            }
        }
        PathEvent::Selected {
            id,
            remote_addr,
            local_addr,
            ..
        } => {
            selected.insert(*id);
            if remote_addr.is_relay() {
                warn!(
                    target: "irohdiag",
                    "[{role}] DATA PATH -> RELAY {id:?} remote={remote_addr} local={local_addr:?} -- application data is being relayed"
                )
            } else if remote_addr.is_ip() {
                info!(
                    target: "irohdiag",
                    "[{role}] DATA PATH -> DIRECT {id:?} remote={remote_addr} local={local_addr:?} -- application data is not relayed"
                )
            } else {
                info!(
                    target: "irohdiag",
                    "[{role}] DATA PATH -> {} {id:?} remote={remote_addr} local={local_addr:?}",
                    path_kind(remote_addr)
                )
            }
        }
        PathEvent::Closed {
            id,
            remote_addr,
            local_addr,
            last_stats,
            ..
        } => {
            let was_selected = selected.remove(id);
            if was_selected || remote_addr.is_relay() {
                info!(
                    target: "irohdiag",
                    "[{role}] path CLOSED {id:?} {} remote={remote_addr} local={local_addr:?} finals={}",
                    if was_selected { "previously-selected" } else { "relay-backup" },
                    render_path_stats(last_stats)
                )
            } else {
                debug!(
                    target: "irohdiag",
                    "[{role}] candidate IP path CLOSED {id:?} remote={remote_addr} finals={}",
                    render_path_stats(last_stats)
                )
            }
        }
        PathEvent::Lagged { missed, .. } => {
            warn!(target: "irohdiag", "[{role}] path event stream lagged, missed {missed}")
        }
        _ => {}
    }
}

fn path_kind(addr: &iroh::TransportAddr) -> &'static str {
    if addr.is_ip() {
        "kind=direct/ip"
    } else if addr.is_relay() {
        "kind=relay"
    } else {
        "kind=custom"
    }
}

fn log_closed(role: &str, closed: Option<Closed>) {
    match closed {
        Some(closed) => {
            let mut details = format!(
                "  reason: {:?}\n  totals: {}\n",
                closed.reason,
                render_conn_stats_short(&closed.stats)
            );
            for (id, stats) in &closed.path_stats {
                let _ = writeln!(details, "  final path {id:?}: {}", render_path_stats(stats));
            }
            info!(target: "irohdiag", "[{role}] connection closed\n{details}");
        }
        None => info!(target: "irohdiag", "[{role}] connection closed before close info was available"),
    }
}

fn selected_path(conn: &Connection) -> Option<(bool, String)> {
    conn.paths().iter().find(|path| path.is_selected()).map(|path| {
        let label = if path.is_relay() {
            format!("RELAY {}", path.remote_addr())
        } else if path.is_ip() {
            format!("DIRECT {}", path.remote_addr())
        } else {
            format!("CUSTOM {}", path.remote_addr())
        };
        (path.is_relay(), label)
    })
}

fn render_conn_stats(conn: &Connection) -> String {
    let mut out = String::new();
    let path = selected_path(conn)
        .map(|(_, label)| label)
        .unwrap_or_else(|| "none selected".to_string());
    let _ = writeln!(out, "  DATA PATH: {path}");
    let paths = conn.paths();
    if paths.is_empty() {
        let _ = writeln!(out, "  no open paths in snapshot");
    }
    for path in paths.iter() {
        let stats = path.stats();
        let _ = writeln!(
            out,
            "  path {:?} {}{} remote={} local={:?} rtt={:.1}ms cwnd={}B mtu={}B tx={}pkt/{}B rx={}pkt/{}B lost={}pkt plpmtud_probes={} blackholes={} congestion_events={} bandwidth_estimate={:?}",
            path.id(),
            if path.is_selected() { "[SELECTED] " } else { "[backup] " },
            path_kind(path.remote_addr()),
            path.remote_addr(),
            path.local_addr(),
            stats.rtt.as_secs_f64() * 1000.0,
            stats.cwnd,
            stats.current_mtu,
            stats.udp_tx.datagrams,
            stats.udp_tx.bytes,
            stats.udp_rx.datagrams,
            stats.udp_rx.bytes,
            stats.lost_packets,
            stats.sent_plpmtud_probes,
            stats.black_holes_detected,
            stats.congestion_events,
            stats.bandwidth_estimate
        );
    }
    let _ = writeln!(out, "  {}", render_conn_stats_short(&conn.stats()));
    out.trim_end().to_string()
}

fn render_conn_stats_short(stats: &iroh::endpoint::ConnectionStats) -> String {
    format!(
        "udp_tx={}dgram/{}B udp_rx={}dgram/{}B sent={}pkt/{}B lost={}pkt/{}B path_challenge_tx={} path_challenge_rx={} add_address_tx={} reach_out_tx={}",
        stats.udp_tx.datagrams,
        stats.udp_tx.bytes,
        stats.udp_rx.datagrams,
        stats.udp_rx.bytes,
        stats.sent_packets,
        stats.sent_bytes,
        stats.lost_packets,
        stats.lost_bytes,
        stats.frame_tx.path_challenge,
        stats.frame_rx.path_challenge,
        stats.frame_tx.add_address,
        stats.frame_tx.reach_out
    ) + &format!(
        " datagram_tx={} datagram_rx={}",
        stats.frame_tx.datagram, stats.frame_rx.datagram
    )
}

fn render_path_stats(stats: &PathStats) -> String {
    format!(
        "udp_tx={}dgram/{}B udp_rx={}dgram/{}B rtt={:.1}ms cwnd={}B mtu={}B sent={}pkt lost={}pkt plpmtud_probes={} blackholes={} congestion_events={} bandwidth_estimate={:?}",
        stats.udp_tx.datagrams,
        stats.udp_tx.bytes,
        stats.udp_rx.datagrams,
        stats.udp_rx.bytes,
        stats.rtt.as_secs_f64() * 1000.0,
        stats.cwnd,
        stats.current_mtu,
        stats.sent_packets,
        stats.lost_packets,
        stats.sent_plpmtud_probes,
        stats.black_holes_detected,
        stats.congestion_events,
        stats.bandwidth_estimate
    )
}

#[derive(Debug, Clone)]
struct DiagHooks;

impl EndpointHooks for DiagHooks {
    async fn before_connect(
        &self,
        remote_addr: &EndpointAddr,
        alpn: &[u8],
    ) -> BeforeConnectOutcome {
        info!(
            target: "irohdiag",
            "before_connect: id={} alpn={} supplied direct={:?} supplied relay={:?}",
            remote_addr.id,
            String::from_utf8_lossy(alpn),
            remote_addr.ip_addrs().collect::<Vec<_>>(),
            remote_addr.relay_urls().collect::<Vec<_>>()
        );
        BeforeConnectOutcome::Accept
    }

    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        let paths = conn.paths();
        let mut rendered = String::new();
        for path in paths.iter() {
            let stats = path.stats();
            let _ = writeln!(
                rendered,
                "    {:?} {}{} remote={} local={:?} rtt={:.1}ms mtu={}B",
                path.id(),
                if path.is_selected() { "[SELECTED] " } else { "[backup] " },
                path_kind(path.remote_addr()),
                path.remote_addr(),
                path.local_addr(),
                stats.rtt.as_secs_f64() * 1000.0,
                stats.current_mtu
            );
        }
        if rendered.is_empty() {
            rendered = "    (path list is empty at handshake time)".to_string();
        }
        info!(
            target: "irohdiag",
            "after_handshake: side={:?} remote={} alpn={} paths={}\n{}",
            conn.side(),
            conn.remote_id().fmt_short(),
            String::from_utf8_lossy(conn.alpn()),
            paths.len(),
            rendered.trim_end()
        );
        AfterHandshakeOutcome::Accept
    }
}
