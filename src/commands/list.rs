//! `list` and `search`: what the agent would serve, and what the vault holds.

use std::path::Path;

use crate::config::Config;
use crate::error::Result;
use crate::lpass::{self, Access};
use crate::{identities, keystore, socket, text};

/// Print the keys the agent would serve, and write them down for the next
/// start.
pub async fn list(config_path: &Path) -> Result<()> {
    let config = Config::load_or_default(config_path)?;
    let client = super::one_shot_client(&config)?;
    let keys = keystore::effective_keys(&client, &config, Access::Asking).await?;
    let store = keystore::KeyStore::load(client.as_ref(), &keys, &config).await?;
    // Rewrites what the next start reads. A running agent does not read
    // this; it refreshes itself after a signature.
    // Before the first start there is no socket directory yet, and a file
    // the next start is meant to read cannot go into a directory that
    // is not there.
    let socket_path = config.socket_path()?;
    socket::prepare_parent(&socket_path)?;
    keystore::remember_if_complete(&identities::path_for(&socket_path), &store);
    for entry in store.entries() {
        println!(
            "{}  {}  {}  [id: {}]  confirm={}",
            entry.fingerprint(),
            entry.public.algorithm(),
            entry.name,
            entry.item_id,
            if entry.confirm { "on" } else { "off" },
        );
    }
    Ok(())
}

/// Interactive helper: find the vault's SSH Key items (optionally filtered
/// by name) and print pin-ready config snippets.
pub async fn search(config_path: &Path, query: Option<&str>) -> Result<()> {
    // Must work before any config exists — it's the setup helper.
    let config = Config::load_or_default(config_path)?;
    let client = super::one_shot_client(&config)?;
    let found = lpass::discover_ssh_key_items(client.clone(), query, Access::Asking).await?;
    if found.is_empty() {
        match query {
            Some(query) => println!("no SSH Key items matching {query:?}"),
            None => println!("no SSH Key items in the vault"),
        }
        return Ok(());
    }

    for item in &found {
        println!(
            "✓ {}  [id: {}]",
            text::escape_for_display(&item.name),
            item.id
        );
    }
    println!(
        "\nthe agent serves all of these automatically; to pin a subset, add to \
         ~/.config/lastpass-ssh-agent/config.toml:"
    );
    for item in &found {
        println!("{}", pin_snippet(item));
    }
    Ok(())
}

/// A `[[keys]]` entry pinning one item, ready to paste.
///
/// Vault names are untrusted twice over. Escaped for display first, as on
/// the line that lists them: TOML's own escaping stops at what would break a
/// string, and lets through what redraws a terminal or reverses how a line
/// reads. Then serialized as TOML, so quotes and backslashes cannot break or
/// extend the snippet. The name is a label — the id is what pins — so one
/// that pastes as its escaped self costs nothing.
fn pin_snippet(item: &lpass::ItemSummary) -> String {
    let name = item.name.rsplit('/').next().unwrap_or(&item.name);
    format!(
        "\n[[keys]]\nid = {}\nname = {}",
        toml::Value::String(item.id.clone()),
        toml::Value::String(text::escape_for_display(name)),
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn snippet_for(name: &str) -> String {
        pin_snippet(&lpass::ItemSummary {
            id: "123".into(),
            name: name.into(),
        })
    }

    #[test]
    fn a_snippet_names_the_item_without_its_folder() {
        assert_eq!(
            snippet_for("Shared-Team/Servers/prod"),
            "\n[[keys]]\nid = \"123\"\nname = \"prod\""
        );
    }

    #[test]
    fn a_name_that_would_end_the_string_cannot() {
        // an attempt to close the name and pin an item of its own choosing
        let snippet = snippet_for("a\"\nid = \"999");
        assert_eq!(
            snippet,
            "\n[[keys]]\nid = \"123\"\nname = 'a\"\\x0aid = \"999'"
        );
        // and read back as config it is still one key, with the id it had
        let pinned: Config = toml::from_str(&snippet).unwrap();
        assert_eq!(pinned.keys.len(), 1);
        assert_eq!(pinned.keys[0].id, "123");
    }

    #[test]
    fn a_name_that_would_reverse_or_redraw_the_line_reaches_the_terminal_escaped() {
        // a bidi override, a zero-width space and a C1 control: none of which
        // TOML escapes, and all of which the listing line already does
        assert_eq!(
            snippet_for("prod\u{202e}yek\u{200b}\u{9b}2J"),
            "\n[[keys]]\nid = \"123\"\nname = 'prod\\u{202e}yek\\u{200b}\\x9b2J'"
        );
    }
}
