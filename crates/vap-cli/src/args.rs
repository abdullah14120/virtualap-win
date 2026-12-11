use vap_core::config::VapOpts;

#[derive(Debug, Clone)]
pub enum Command {
    Help,
    Start {
        overrides: Vec<(String, String)>,
        foreground: bool,
        save_conf: bool,
    },
    /// أمر داخلي تستدعيه عملية `start` لتشغيل المراقب في الخلفية
    InternalDaemon,
    Stop,
    Status,
    Clients,
    Interfaces,
    Caps,
    Block {
        mac: String,
        name: Option<String>,
    },
    Unblock {
        mac: String,
    },
    Blocked,
    Allow {
        mac: String,
        name: Option<String>,
    },
    Disallow {
        mac: String,
    },
    Allowed,
    AllowOnly {
        mode: Option<bool>,
    },
}

pub fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.is_empty() {
        return Ok(Command::Help);
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "help" | "-h" | "--help" => Ok(Command::Help),
        "__daemon" => Ok(Command::InternalDaemon),
        "stop" => Ok(Command::Stop),
        "status" => Ok(Command::Status),
        "clients" => Ok(Command::Clients),
        "interfaces" => Ok(Command::Interfaces),
        "caps" => Ok(Command::Caps),
        "blocked" => Ok(Command::Blocked),
        "allowed" => Ok(Command::Allowed),

        "start" => parse_start_flags(rest),

        "block" => {
            let mac = rest
                .first()
                .ok_or_else(|| "Usage: virtualap block <mac> [name]".to_string())?
                .clone();
            let name = rest.get(1).cloned();
            Ok(Command::Block { mac, name })
        }
        "unblock" => {
            let mac = rest
                .first()
                .ok_or_else(|| "Usage: virtualap unblock <mac>".to_string())?
                .clone();
            Ok(Command::Unblock { mac })
        }
        "allow" => {
            let mac = rest
                .first()
                .ok_or_else(|| "Usage: virtualap allow <mac> [name]".to_string())?
                .clone();
            let name = rest.get(1).cloned();
            Ok(Command::Allow { mac, name })
        }
        "disallow" => {
            let mac = rest
                .first()
                .ok_or_else(|| "Usage: virtualap disallow <mac>".to_string())?
                .clone();
            Ok(Command::Disallow { mac })
        }
        "allow-only" => match rest.first().map(String::as_str) {
            None => Ok(Command::AllowOnly { mode: None }),
            Some("on") => Ok(Command::AllowOnly { mode: Some(true) }),
            Some("off") => Ok(Command::AllowOnly { mode: Some(false) }),
            Some(other) => Err(format!(
                "Invalid allow-only value '{other}' (expected 'on' or 'off')"
            )),
        },
        other => Err(format!(
            "Unknown command '{other}'. Run 'virtualap help' for usage."
        )),
    }
}

fn parse_start_flags(args: &[String]) -> Result<Command, String> {
    let mut overrides = Vec::new();
    let mut foreground = false;
    let mut save_conf = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-h" | "--help" => return Ok(Command::Help),
            "-f" | "--foreground" => {
                foreground = true;
                i += 1;
            }
            "--save" => {
                save_conf = true;
                i += 1;
            }
            _ => {
                let key = match flag {
                    "-s" => "SSID",
                    "-p" => "PASSWORD",
                    "-o" => "UPSTREAM",
                    "-b" => "BAND",
                    "-c" => "CHANNEL",
                    "-W" => "WIDTH",
                    "-g" => "IP_GW",
                    "-d" => "DNS_SERVERS",
                    "-w" => "PHY_IFACE",
                    "-H" => "HIDDEN",
                    "-A" => "SECURITY",
                    "-M" => "PMF",
                    "-T" => "TTL_FIX",
                    "-6" => "IPV6",
                    "-a" => "WIFI_AWAKE",
                    unknown => {
                        return Err(format!("Unknown option '{unknown}' for start"));
                    }
                };

                i += 1;
                if i >= args.len() {
                    return Err(format!("Option '{flag}' requires a value"));
                }
                overrides.push((key.to_string(), args[i].clone()));
                i += 1;
            }
        }
    }

    Ok(Command::Start {
        overrides,
        foreground,
        save_conf,
    })
}

pub fn apply_overrides(opts: &mut VapOpts, overrides: &[(String, String)]) {
    for (k, v) in overrides {
        opts.apply_key(k, v.clone());
    }
}

pub fn print_usage() {
    println!(
        r#"VirtualAP for Windows (Rust / WinDivert Edition)

Usage:
  virtualap <start|stop|status|clients|interfaces|caps> [options]
  virtualap <block|allow> <mac> [name]
  virtualap <unblock|disallow> <mac>
  virtualap <blocked|allowed>
  virtualap allow-only [on|off]
  virtualap help

Start options:
  -s <ssid>       Network name (required unless set in ap.conf)
  -p <password>   WPA2 passphrase (8..63 characters)
  -o <upstreams>  'auto' or comma-separated adapter names (Kill-Switch mode)
  -b <2|5>        Preferred Wi-Fi band (default: 2)
  -c <channel>    Channel hint (managed by Windows WLAN driver)
  -W <width>      Width hint: auto, 20, 40, 80
  -g <gateway>    Static IPv4 gateway address (default: 192.168.42.1)
  -d <dns>        Comma-separated IPv4 DNS servers (default: 1.1.1.1,8.8.8.8)
  -H <0|1>        Hidden SSID hint
  -A <security>   open, wpa2, wpa2wpa3, wpa3 (default: wpa2)
  -T <0|1>        Enable TTL fix (TTL=64) via WinDivert
  -6 <0|1>        IPv6 toggle (currently IPv4-only on Windows engine)
  -f,--foreground Run in foreground console (Ctrl+C to stop)
  --save          Persist effective options into ap.conf before starting"#
    );
}
