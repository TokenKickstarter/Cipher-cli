//! `cipher-cli recv` — Poll for incoming messages and display them

use crate::identity_store;
use client_core::message::MessageType;
use colored::Colorize;
use std::sync::Arc;

pub async fn run(follow: bool, interval: u64) -> Result<(), String> {
    let identity = identity_store::get_identity()?;

    let our_addr = identity.evm_address();
    let short = if our_addr.len() > 10 {
        format!("{}...{}", &our_addr[..6], &our_addr[our_addr.len() - 4..])
    } else {
        our_addr
    };
    println!("  {} Listening as {}...", "📡".dimmed(), short.cyan());

    let client = Arc::new(crate::commands::mode::create_swarm_client(identity));
    let client_clone = client.clone();
    client_clone.start_sync_daemon();

    client_core::network_bundle::ensure_federated_pools().await;

    let poll_sender = client_core::transport::direct::DefaultSender {
        direct: client.transport.direct.clone(),
    };

    loop {
        client.transport.direct.poll_incoming(&poll_sender).await;
        client.process_incoming().await;

        let messages = client.receive_all().await;

        if messages.is_empty() {
            if !follow {
                println!("{}", "📭 No new messages.".dimmed());
                break;
            }
        } else {
            for msg in &messages {
                print_message(msg);
            }
        }

        if !follow {
            break;
        }

        if !client.has_pending_inbox().await {
            print!("{}", ".".dimmed());
            let _ = std::io::Write::flush(&mut std::io::stdout());
            tokio::select! {
                _ = client.inbox_notify.notified() => {}
                _ = tokio::time::sleep(tokio::time::Duration::from_secs(interval)) => {}
            }
        }
    }

    println!();
    Ok(())
}

fn print_message(msg: &client_core::message::CipherMessage) {
    let time = msg.timestamp.format("%H:%M:%S");
    let sender_short = if msg.sender.len() > 10 {
        format!(
            "{}...{}",
            &msg.sender[..6],
            &msg.sender[msg.sender.len() - 4..]
        )
    } else {
        msg.sender.clone()
    };

    match &msg.msg_type {
        MessageType::Text => {
            let text = String::from_utf8_lossy(&msg.payload);
            println!();
            println!(
                "  {} {} {}",
                format!("[{}]", time).dimmed(),
                sender_short.cyan().bold(),
                "→".dimmed(),
            );
            println!("  {}", text.white());
        }
        MessageType::File(meta) => {
            // Save file to ~/Downloads/cipher-files/
            let download_dir = dirs::download_dir()
                .unwrap_or_else(|| std::path::PathBuf::from("."))
                .join("cipher-files");
            std::fs::create_dir_all(&download_dir).ok();

            let safe_name = crate::ui::sanitize_attachment_filename(&meta.file_name);
            let dest = download_dir.join(&safe_name);

            // Avoid overwriting — add suffix if exists
            let dest = if dest.exists() {
                let stem = dest
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let ext = dest
                    .extension()
                    .map(|e| format!(".{}", e.to_string_lossy()))
                    .unwrap_or_default();
                let ts = chrono::Utc::now().format("%H%M%S");
                download_dir.join(format!("{}-{}{}", stem, ts, ext))
            } else {
                dest
            };

            match std::fs::write(&dest, &msg.payload) {
                Ok(_) => {
                    println!();
                    println!(
                        "  {} {} {} 📎 {}",
                        format!("[{}]", time).dimmed(),
                        sender_short.cyan().bold(),
                        "→".dimmed(),
                        format!("{} ({} bytes)", meta.file_name, meta.size_bytes).yellow(),
                    );
                    println!(
                        "  {} {}",
                        "💾 Saved:".green(),
                        dest.display().to_string().white().bold(),
                    );
                }
                Err(e) => {
                    println!();
                    println!(
                        "  {} {} {} 📎 {} (save failed: {})",
                        format!("[{}]", time).dimmed(),
                        sender_short.cyan().bold(),
                        "→".dimmed(),
                        format!("{} ({} bytes)", meta.file_name, meta.size_bytes).yellow(),
                        e,
                    );
                }
            }
        }
        MessageType::CallSignal(_) => {
            println!(
                "  {} {} {} 📞 {}",
                format!("[{}]", time).dimmed(),
                sender_short.cyan().bold(),
                "→".dimmed(),
                "Call signal".yellow(),
            );
        }
        _ => {
            println!(
                "  {} {} {} {:?}",
                format!("[{}]", time).dimmed(),
                sender_short.cyan().bold(),
                "→".dimmed(),
                msg.msg_type,
            );
        }
    }
}
