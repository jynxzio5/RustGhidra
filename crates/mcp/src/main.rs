//! Lets AI agents drive the analysis engine. Speaks the Model Context Protocol over stdin and
//! stdout, so an agent starts this program itself and nothing listens on the network.

mod session;
mod text;
mod tools;

use std::io::{IsTerminal, stdin};

use rmcp::{ServiceExt, transport::stdio};

use tools::Tools;

pub const VERSION: &str = match option_env!("RUSTGHIDRA_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().any(|argument| argument == "--version") {
        println!("rustghidra-mcp {VERSION}");
        return Ok(());
    }
    if stdin().is_terminal() {
        let program = std::env::current_exe()?;
        println!(
            "rustghidra-mcp {VERSION}\n\nAI agents start this program themselves. To add it to \
             Claude Code, run:\n\n  claude mcp add rustghidra -- \"{0}\"\n\nIn other agents, add \
             an MCP server with this command:\n\n  {0}\n\nWith --scripts after it, agents can also run \
             Ghidra scripts, which can do anything on this computer that you can.",
            program.display()
        );
        return Ok(());
    }
    let tools = Tools::new(std::env::args().any(|argument| argument == "--scripts"));
    let session = tools.session();
    tools.serve(stdio()).await?.waiting().await?;
    session.lock().await.shut_down().await;
    Ok(())
}
