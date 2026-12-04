use clap::{Parser, Subcommand};
use colored::Colorize;

mod commands;
mod identity_store;
mod session;
mod ui;

/// Cipher CLI — Send & receive E2EE messages from the terminal
///
/// Uses the same encryption, identity, and transport layers as the
/// Cipher mobile app. All messages are AES-256-GCM encrypted end-to-end.
/// Powered by the TKS blockchain for identity, usernames, and tokenomics.
#[derive(Parser)]
#[command(name = "cipher-cli")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "⚔️  Cipher CLI — Encrypted messaging from the terminal", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    // ── Interactive ───────────────────────────────────────

    /// Open interactive chat shell (unified inbox)
    Shell,

    // ── Identity ──────────────────────────────────────────

    /// Generate a new identity (BIP-39 seed phrase → all keypairs)
    Init {
        /// Use 24-word seed phrase instead of 12
        #[arg(long, default_value_t = false)]
        words24: bool,
    },

    /// Restore identity from an existing seed phrase
    Restore {
        /// The BIP-39 seed phrase (12 or 24 words, quoted)
        #[arg(required = true)]
        seed_phrase: Vec<String>,
    },

    /// Display your identity (addresses, public keys)
    Whoami,

    /// Export your seed phrase (use with caution!)
    Export,

    /// Unlock your identity (no password needed for 4 hours)
    Login,

    /// Lock your identity (destroy session)
    Logout,

    // ── Messaging ─────────────────────────────────────────

    /// Send an encrypted message to a recipient
    Send {
        /// Recipient's EVM address (0x...) or @username
        #[arg(required = true)]
        recipient: String,

        /// The message to send
        #[arg(required = true)]
        message: Vec<String>,
    },

    /// Send an encrypted file (image, video, document, etc.)
    SendFile {
        /// Recipient's EVM address (0x...) or @username
        #[arg(required = true)]
        recipient: String,

        /// Path to the file to send
        #[arg(required = true)]
        file: String,
    },

    /// Poll for incoming messages and display them
    Recv {
        /// Keep listening for new messages (live mode)
        #[arg(short, long, default_value_t = false)]
        follow: bool,

        /// Poll interval in seconds (default: 5)
        #[arg(short, long, default_value_t = 5)]
        interval: u64,
    },

    /// Interactive chat with a peer (send & receive in real-time)
    Chat {
        /// Peer's EVM address (0x...) or @username
        #[arg(required = true)]
        peer: String,
    },

    /// List all known conversation peers
    Contacts,

    // ── Network ───────────────────────────────────────────

    /// Transport, relay pool, and inbox summary
    Status,

    /// Federated relays (auto-refresh from TKS + relay discovery)
    Network {
        /// Skip live refresh; show bundle bootstrap relays only
        #[arg(long, default_value_t = false)]
        bundle_only: bool,
    },

    /// View or set privacy transport mode (direct, iroh, tor, nym, front, auto)
    Mode {
        /// Transport mode: iroh, direct, tor, nym, front, or auto
        mode: Option<String>,
    },

    // ── TKS Blockchain ────────────────────────────────────

    /// Register a @username on the TKS blockchain (FREE)
    Register {
        /// Username to register (e.g., ninja or @ninja)
        #[arg(required = true)]
        username: String,
    },

    /// Look up a @username → address (or address → @username)
    Lookup {
        /// @username or 0x... address to look up
        #[arg(required = true)]
        query: String,
    },

    /// Check TKS token balance
    Balance {
        /// Address to check (defaults to your own)
        address: Option<String>,
    },

    /// Query TKS blockchain node info (block height, runtime, pallets)
    NodeInfo,

    /// Send TKS native coins to an address or @username
    Transfer {
        /// Recipient EVM address (0x...) or @username
        #[arg(required = true)]
        recipient: String,

        /// Amount in TKS (e.g. 1.5)
        #[arg(required = true)]
        amount: String,
    },

    /// Multi-user group management and messaging
    Group {
        /// Action: create, list, add, info, send, leave
        #[arg(required = true)]
        action: String,

        /// Arguments for the action
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// Broadcast channels management and posting
    Channel {
        /// Action: create, list, post, sub, unsub
        #[arg(required = true)]
        action: String,

        /// Arguments for the action
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn print_banner() {
    ui::blank();
    println!(
        "  {}  {}",
        "⚔".cyan().bold(),
        "Cipher".white().bold()
    );
    if session::is_session_active() {
        if let Some(addr) = session::session_address() {
            let remaining = session::session_remaining_secs().unwrap_or(0);
            let hours = remaining / 3600;
            let mins = (remaining % 3600) / 60;
            let short = if addr.len() > 14 {
                format!("{}…{}", &addr[..8], &addr[addr.len() - 4..])
            } else {
                addr
            };
            println!(
                "  {}  {}  {}",
                "session".dimmed(),
                short.green(),
                format!("{hours}h {mins}m").dimmed()
            );
        }
    } else {
        println!(
            "  {}  {}",
            "session".dimmed(),
            "locked — `cipher-cli login`".dimmed()
        );
    }
}

#[tokio::main]
async fn main() {
    client_core::ensure_rustls_provider();

    // Default to ERROR level — only real fatal errors show in the interactive shell.
    // Set RUST_LOG=warn, RUST_LOG=info, or RUST_LOG=debug for verbose diagnostics.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("error"))
        .format_timestamp_secs()
        .init();

    let cli = Cli::parse();

    print_banner();

    let result = match cli.command {
        // No subcommand → interactive shell
        None | Some(Commands::Shell) => {
            commands::shell::run().await
        }

        // Identity
        Some(Commands::Init { words24 }) => {
            commands::init::run(words24).await
        }
        Some(Commands::Restore { seed_phrase }) => {
            let phrase = seed_phrase.join(" ");
            commands::restore::run(&phrase).await
        }
        Some(Commands::Whoami) => {
            commands::whoami::run().await
        }
        Some(Commands::Export) => {
            commands::export::run().await
        }
        Some(Commands::Login) => {
            run_login().await
        }
        Some(Commands::Logout) => {
            run_logout().await
        }

        // Messaging
        Some(Commands::Send { recipient, message }) => {
            let msg = message.join(" ");
            commands::send::run(&recipient, &msg).await
        }
        Some(Commands::SendFile { recipient, file }) => {
            commands::send_file::run(&recipient, &file).await
        }
        Some(Commands::Recv { follow, interval }) => {
            commands::recv::run(follow, interval).await
        }
        Some(Commands::Chat { peer }) => {
            commands::chat::run(&peer).await
        }
        Some(Commands::Contacts) => {
            commands::contacts::run().await
        }
        Some(Commands::Status) => {
            commands::status::run().await
        }

        // TKS Blockchain
        Some(Commands::Register { username }) => {
            commands::register::run(&username).await
        }
        Some(Commands::Lookup { query }) => {
            commands::lookup::run(&query).await
        }
        Some(Commands::Balance { address }) => {
            commands::balance::run(address.as_deref()).await
        }
        Some(Commands::NodeInfo) => {
            commands::node_info::run().await
        }
        Some(Commands::Transfer { recipient, amount }) => {
            commands::transfer::run(&recipient, &amount).await
        }
        Some(Commands::Mode { mode }) => {
            commands::mode::run(mode.as_deref()).await
        }
        Some(Commands::Group { action, args }) => {
            commands::groups::run(&action, &args).await
        }
        Some(Commands::Channel { action, args }) => {
            commands::channels::run(&action, &args).await
        }
        Some(Commands::Network { bundle_only }) => {
            commands::network::run(bundle_only).await
        }
    };

    if let Err(e) = result {
        eprintln!("  {} {}", "✗".red().bold(), e);
        std::process::exit(1);
    }
}

/// `cipher-cli login` — Unlock identity for 4 hours
async fn run_login() -> Result<(), String> {
    if session::is_session_active() {
        let remaining = session::session_remaining_secs().unwrap_or(0);
        let hours = remaining / 3600;
        let mins = (remaining % 3600) / 60;
        println!("  {} Already logged in ({}h {}m remaining)", "✓".green(), hours, mins);
        println!("  {}", "Run `cipher-cli logout` to lock.".dimmed());
        return Ok(());
    }

    let password = identity_store::prompt_password("  🔑 Password: ");
    let identity = identity_store::load_identity(&password)?;

    session::create_session(&identity)?;

    let addr = identity.evm_address();
    let short = if addr.len() > 10 {
        format!("{}...{}", &addr[..6], &addr[addr.len()-4..])
    } else {
        addr
    };

    println!();
    println!("  {} Unlocked as {}", "✓".green().bold(), short.cyan());
    println!("  {} Session active for 4 hours", "⏱".dimmed());
    println!("  {} No password needed for subsequent commands", "💡".dimmed());
    println!();

    Ok(())
}

/// `cipher-cli logout` — Destroy active session
async fn run_logout() -> Result<(), String> {
    if !session::is_session_active() {
        println!("  {} Not logged in.", "ℹ".dimmed());
        return Ok(());
    }

    session::destroy_session()?;
    println!("  {} Session destroyed. Identity locked.", "🔒".yellow());
    println!();

    Ok(())
}
