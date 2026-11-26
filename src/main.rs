//! Run an nginx OCI image in a detached microsandbox and publish guest ports
//! 80/443 directly on the host's port 80/443, over IPv4 and IPv6 where the
//! host supports them.
//!
//! The microsandbox host runtime (`msb machine`) performs the privileged port
//! bind. This binary raises CAP_NET_BIND_SERVICE into its ambient set before
//! creating the Tokio runtime, and microsandbox launches the detached runtime
//! with that capability. The capability only affects this process tree; it
//! never touches the `msb` file on disk.
//!
//! This program does not stay in the foreground. It creates the sandbox, starts
//! the image's default CMD in the background, and exits. The sandbox remains
//! running under microsandbox's detached runtime.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use ipnetwork::IpNetwork;
use microsandbox::sandbox::StatVirtualization;
use microsandbox::{MicrosandboxError, NetworkAction, NetworkPolicy, NetworkRule, Sandbox};
use serde::Deserialize;

const SANDBOX_NAME: &str = "nginx";
const IMAGE: &str = "nginx:latest";
const MEMORY_MIB: u32 = 1024;
const CPUS: u8 = 1;
const NGINX_CONF_DIR: &str = "nginx-conf";
const EGRESS_CONFIG: &str = "nginx-msb.toml";

const CAP_NET_BIND_SERVICE: u32 = 10;
const CAP_VERSION_3: u32 = 0x2008_0522;

// Stable Linux UAPI values. Spelled out instead of relying on libc exposing
// every prctl constant on every target.
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;

const HOST_HTTP_PORT: u16 = 80;
const HOST_HTTPS_PORT: u16 = 443;
const GUEST_HTTP_PORT: u16 = 80;
const GUEST_HTTPS_PORT: u16 = 443;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Command {
    Start,
    Stop,
    Help,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LauncherConfig {
    /// Explicit egress destinations. IPv4/IPv6 addresses and CIDRs are
    /// accepted; `host` is the host's loopback, and `private` is shorthand for
    /// any RFC1918/ULA/CGNAT address. One port per entry.
    #[serde(default)]
    allowed_egress: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EgressProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum EgressTarget {
    Host,
    Private,
    Ip(IpAddr),
    Cidr(IpNetwork),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EgressAllow {
    target: EgressTarget,
    port: u16,
    protocol: EgressProtocol,
}

fn main() -> ExitCode {
    let command = match parse_command() {
        Ok(command) => command,
        Err(error) => {
            eprintln!("nginx-msb: {error}");
            eprintln!();
            eprintln!("{}", usage());
            return ExitCode::FAILURE;
        }
    };

    if command == Command::Help {
        println!("{}", usage());
        return ExitCode::SUCCESS;
    }

    // Only starting needs the privileged port capability. Stopping talks to the
    // existing runtime, so it must remain usable without setcap.
    if command == Command::Start {
        // This must happen before the Tokio runtime is built. Capabilities are
        // per-thread: every runtime worker (and the blocking-pool thread that
        // launches `msb machine`) inherits the ambient set at thread creation.
        if let Err(error) = raise_ambient_capability() {
            eprintln!("nginx-msb: {error}");
            eprintln!();
            eprintln!("{}", launch_hint());
            return ExitCode::FAILURE;
        }
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("nginx-msb: could not create Tokio runtime: {error}");
            return ExitCode::FAILURE;
        }
    };

    let result = match command {
        Command::Start => runtime.block_on(run()),
        Command::Stop => runtime.block_on(stop_sandbox()),
        Command::Help => unreachable!("help is handled before runtime creation"),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nginx-msb: {error}");
            ExitCode::FAILURE
        }
    }
}

fn parse_command() -> Result<Command, String> {
    let mut args = std::env::args().skip(1);
    let command = match args.next().as_deref() {
        None | Some("start") => Command::Start,
        Some("stop" | "--stop") => Command::Stop,
        Some("-h" | "--help" | "help") => Command::Help,
        Some(other) => return Err(format!("unknown command {other:?}")),
    };

    if let Some(extra) = args.next() {
        return Err(format!("unexpected argument {extra:?}"));
    }

    Ok(command)
}

fn usage() -> &'static str {
    "usage: nginx-msb [start|stop]\n\
     \n\
     \x20 start   start the detached nginx sandbox (default)\n\
     \x20 stop    gracefully stop the nginx sandbox\n\
     \x20 help    show this message"
}

async fn stop_sandbox() -> Result<(), Box<dyn std::error::Error>> {
    println!("stopping sandbox {SANDBOX_NAME}");

    let sandbox = match Sandbox::get(SANDBOX_NAME).await {
        Ok(sandbox) => sandbox,
        Err(MicrosandboxError::SandboxNotFound(_)) => {
            println!("sandbox {SANDBOX_NAME} is not running");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };

    // `stop()` waits for the runtime's ownership release by inspecting
    // `/proc/<msb-machine>/fd`. A runtime that inherited a capability is
    // non-dumpable, so an unprivileged caller gets EACCES there. Dispatch the
    // shutdown through the control socket instead; it does not need ptrace-like
    // access. Then observe the database status until the runtime updates it.
    sandbox.request_stop().await?;
    println!("waiting for sandbox {SANDBOX_NAME} to stop");

    match tokio::time::timeout(Duration::from_secs(30), sandbox.wait_until_stopped()).await {
        Ok(result) => {
            result?;
        }
        Err(_) => {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                format!("timed out waiting for sandbox {SANDBOX_NAME} to stop"),
            )
            .into());
        }
    }

    println!("sandbox {SANDBOX_NAME} stopped");
    Ok(())
}

fn egress_config_path() -> io::Result<PathBuf> {
    let path = std::env::current_dir()?.join(EGRESS_CONFIG);
    if !path.is_file() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!(
                "{} not found; create it (allowed_egress may be empty for no egress)",
                path.display()
            ),
        ));
    }
    Ok(path)
}

fn load_network_policy() -> Result<(NetworkPolicy, usize), Box<dyn std::error::Error>> {
    let path = egress_config_path()?;
    let contents = std::fs::read_to_string(&path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not read {}: {error}", path.display()),
        )
    })?;
    let config: LauncherConfig = toml::from_str(&contents).map_err(|error| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid {}: {error}", path.display()),
        )
    })?;

    let allows = parse_egress_entries(&config.allowed_egress)?;
    let mut builder = NetworkPolicy::builder()
        .default_egress(NetworkAction::Deny)
        .default_ingress(NetworkAction::Allow);

    for allow in &allows {
        builder = builder.egress(|rule| {
            match allow.protocol {
                EgressProtocol::Tcp => {
                    rule.tcp();
                }
                EgressProtocol::Udp => {
                    rule.udp();
                }
            }
            rule.port(allow.port);
            match &allow.target {
                EgressTarget::Host => rule.allow_host(),
                EgressTarget::Private => rule.allow_private(),
                EgressTarget::Ip(ip) => rule.allow().ip(ip.to_string()),
                EgressTarget::Cidr(network) => rule.allow().cidr(network.to_string()),
            }
        });
    }

    let mut policy = builder
        .build()
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error.to_string()))?;
    // Put DNS first. nginx needs to resolve host.microsandbox.internal (and any
    // private hostnames) before it can connect to the allowlisted IPs. This
    // rule only permits DNS to the sandbox gateway, not arbitrary resolvers.
    policy.rules.insert(0, NetworkRule::allow_dns());

    Ok((policy, allows.len()))
}

fn parse_egress_entries(entries: &[String]) -> Result<Vec<EgressAllow>, String> {
    entries
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            parse_egress_entry(raw)
                .map_err(|error| format!("allowed_egress[{index}] ({raw:?}): {error}"))
        })
        .collect()
}

fn parse_egress_entry(raw: &str) -> Result<EgressAllow, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("empty entry".to_owned());
    }

    let (protocol, destination) = if let Some(rest) = raw.strip_prefix("udp://") {
        (EgressProtocol::Udp, rest)
    } else if let Some(rest) = raw.strip_prefix("tcp://") {
        (EgressProtocol::Tcp, rest)
    } else {
        (EgressProtocol::Tcp, raw)
    };

    let (target, port) = split_target_port(destination)?;
    if port == 0 {
        return Err("port 0 is not valid".to_owned());
    }

    let target = match target {
        "host" => EgressTarget::Host,
        "private" => EgressTarget::Private,
        "loopback" | "127.0.0.1" | "::1" => {
            return Err(
                "the guest's own loopback is not a valid destination; use host:<port> for the host's loopback"
                    .to_owned(),
            );
        }
        other => {
            if let Ok(ip) = other.parse::<IpAddr>() {
                ensure_private_ip(ip)?;
                EgressTarget::Ip(ip)
            } else if let Ok(network) = other.parse::<IpNetwork>() {
                ensure_private_network(network)?;
                EgressTarget::Cidr(network)
            } else {
                return Err(format!(
                    "{other:?} is not an IP address, CIDR, host, or private"
                ));
            }
        }
    };

    Ok(EgressAllow {
        target,
        port,
        protocol,
    })
}

fn split_target_port(input: &str) -> Result<(&str, u16), String> {
    let (target, port) = if let Some(rest) = input.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("missing closing ']' in {input:?}"))?;
        let target = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| format!("expected ':<port>' after IPv6 address in {input:?}"))?;
        (target, port)
    } else {
        input
            .rsplit_once(':')
            .ok_or_else(|| format!("expected <destination>:<port>, got {input:?}"))?
    };

    if target.is_empty() {
        return Err(format!("missing destination in {input:?}"));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid port {port:?} in {input:?}"))?;
    Ok((target, port))
}

fn ensure_private_ip(ip: IpAddr) -> Result<(), String> {
    if match ip {
        IpAddr::V4(ip) => is_private_ipv4(ip),
        IpAddr::V6(ip) => is_private_ipv6(ip),
    } {
        return Ok(());
    }

    Err(format!(
        "{ip} is not a private address; only private LAN destinations are allowed"
    ))
}

fn ensure_private_network(network: IpNetwork) -> Result<(), String> {
    let private = match network {
        IpNetwork::V4(network) => {
            is_private_ipv4(network.network()) && is_private_ipv4(network.broadcast())
        }
        IpNetwork::V6(network) => network.prefix() >= 7 && is_private_ipv6(network.network()),
    };

    if private {
        Ok(())
    } else {
        Err(format!(
            "{network} is not entirely private; only private LAN destinations are allowed"
        ))
    }
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    // RFC1918 plus the RFC6598 carrier-grade NAT range.
    let octets = ip.octets();
    ip.is_private() || (octets[0] == 100 && (octets[1] & 0xc0) == 0x40)
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    // fc00::/7, the unique-local address range.
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

fn nginx_conf_dir() -> io::Result<PathBuf> {
    let path = std::env::current_dir()?.join(NGINX_CONF_DIR);
    if !path.is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotFound,
            format!(
                "{} not found; run nginx-msb from the directory that contains it",
                path.display()
            ),
        ));
    }
    std::fs::canonicalize(&path)
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let nginx_conf = nginx_conf_dir()?;
    let (network_policy, allowed_egress) = load_network_policy()?;
    ensure_runtime().await?;

    let host_binds = host_bind_addresses();
    println!(
        "mounting {} -> /etc/nginx (read-only)",
        nginx_conf.display()
    );
    println!("creating detached sandbox {SANDBOX_NAME} ({IMAGE}, {CPUS} vCPU, {MEMORY_MIB} MiB)");

    let mut builder = Sandbox::builder(SANDBOX_NAME)
        .image(IMAGE)
        .cpus(CPUS)
        .memory(MEMORY_MIB)
        .replace()
        .network(|network| network.policy(network_policy))
        .volume("/etc/nginx", |mount| {
            mount
                .bind(nginx_conf.clone())
                .stat_virtualization(StatVirtualization::Off)
                .readonly()
        });

    for bind in &host_binds {
        builder = builder
            .port_bind(*bind, HOST_HTTP_PORT, GUEST_HTTP_PORT)
            .port_bind(*bind, HOST_HTTPS_PORT, GUEST_HTTPS_PORT);
    }

    let sandbox = builder
        // An empty background command runs the image's effective ENTRYPOINT+CMD
        // after boot. Without this, creating a sandbox only boots the VM.
        .background_command(Vec::<String>::new())
        .detached(true)
        .create_detached()
        .await?;

    // Disarm the creator's SIGTERM safety net so this handle can be dropped
    // without stopping the sandbox. The runtime keeps it alive after we exit.
    sandbox.detach().await;

    println!("sandbox {SANDBOX_NAME} is running");
    println!("published: {}", describe_binds(&host_binds));
    println!("network: {allowed_egress} allowed egress destination(s); everything else denied");
    println!("stop with: nginx-msb stop; remove with: msb remove {SANDBOX_NAME}");

    Ok(())
}

fn host_bind_addresses() -> Vec<IpAddr> {
    let ipv4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let ipv6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

    if !ipv6_available() {
        return vec![ipv4];
    }

    // With bindv6only=0, an IPv6 wildcard is dual-stack: it accepts both
    // IPv4-mapped and native IPv6 connections. Binding 0.0.0.0 as well would
    // conflict with it. If the host has bindv6only=1, the two wildcards are
    // independent and both are required.
    if ipv6_v6only() {
        vec![ipv4, ipv6]
    } else {
        vec![ipv6]
    }
}

fn ipv6_available() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .is_ok_and(|value| value.trim() == "0")
}

fn ipv6_v6only() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/bindv6only").is_ok_and(|value| value.trim() == "1")
}

fn describe_binds(binds: &[IpAddr]) -> String {
    let mut published = Vec::with_capacity(binds.len() * 2);
    for bind in binds {
        let host = match bind {
            IpAddr::V4(address) if address.is_unspecified() => "0.0.0.0".to_owned(),
            IpAddr::V6(address) if address.is_unspecified() => "[::]".to_owned(),
            IpAddr::V4(address) => address.to_string(),
            IpAddr::V6(address) => format!("[{address}]"),
        };
        published.push(format!(
            "{host}:{HOST_HTTP_PORT} -> guest:{GUEST_HTTP_PORT}"
        ));
        published.push(format!(
            "{host}:{HOST_HTTPS_PORT} -> guest:{GUEST_HTTPS_PORT}"
        ));
    }

    let mut description = published.join(", ");
    if binds.len() == 1 && binds[0].is_ipv6() {
        description.push_str(" ([::] is dual-stack: IPv4 and IPv6 are both accepted)");
    }
    description
}

async fn ensure_runtime() -> Result<(), Box<dyn std::error::Error>> {
    let config = microsandbox::config::load_persisted_config_or_default()?;
    let options = microsandbox::setup::InstallOptions::default();
    let expected = options.version.clone();
    let runtime = microsandbox::setup::ensure_runtime(&config, options).await?;

    // `ensure_runtime()` accepts any complete pair it can resolve. An older
    // runtime is not compatible with this SDK's launch contract, so verify the
    // version and replace a stale pair instead of failing later with
    // "no tested sandbox launch contract".
    if msb_version(&runtime.msb_path).as_deref() != Some(expected.as_str()) {
        println!("installed msb does not match SDK {expected}; installing matching runtime");
        microsandbox::setup::install_runtime(
            &config,
            microsandbox::setup::InstallOptions {
                force: true,
                ..Default::default()
            },
        )
        .await?;
    }

    Ok(())
}

fn msb_version(path: &std::path::Path) -> Option<String> {
    let output = std::process::Command::new(path)
        .arg("--version")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()?
        .split_whitespace()
        .last()
        .map(str::to_owned)
}

fn raise_ambient_capability() -> io::Result<()> {
    let mut caps = get_capabilities()?;
    let index = (CAP_NET_BIND_SERVICE / 32) as usize;
    let bit = 1u32 << (CAP_NET_BIND_SERVICE % 32);

    if caps[index].permitted & bit == 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "CAP_NET_BIND_SERVICE is not in this process's permitted set",
        ));
    }

    caps[index].inheritable |= bit;
    set_capabilities(&caps)?;

    let raised = unsafe {
        libc::prctl(
            PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            CAP_NET_BIND_SERVICE as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if raised != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

fn get_capabilities() -> io::Result<[CapData; 2]> {
    let mut header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    let result = unsafe {
        libc::syscall(
            libc::SYS_capget,
            &mut header as *mut CapHeader,
            data.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(data)
}

fn set_capabilities(data: &[CapData; 2]) -> io::Result<()> {
    let header = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let result =
        unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn launch_hint() -> &'static str {
    "give this binary the capability once, then run it as a regular user:\n\
     \x20 sudo setcap 'cap_net_bind_service=+ep' /path/to/nginx-msb\n\
     \x20 /path/to/nginx-msb\n\
     \n\
     Do not setcap `msb` or any other shared executable."
}
