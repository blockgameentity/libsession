use libsession::{hex_encode, Identity, UserGroups};

fn main() {
    println!("libsession-rs example\n");

    // Recover an identity from a mnemonic (this is a test mnemonic — all zeros seed)
    let mnemonic = "gusts federal cavernous ailments push empty berries jaded seventh sifting gags ambush berries";
    let identity = match Identity::from_mnemonic(mnemonic) {
        Ok(id) => {
            println!("Recovered identity:");
            println!("  Account ID:     {}", id.account_id);
            println!("  Ed25519 pubkey: {}", hex_encode(&id.ed25519_pubkey));
            println!("  X25519 pubkey:  {}", hex_encode(&id.x25519_pubkey));
            id
        }
        Err(e) => {
            eprintln!("Recovery failed: {e}");
            return;
        }
    };

    println!();
    print_groups(&identity);
}

fn print_groups(identity: &Identity) {
    println!("Fetching groups from network...");
    let user_groups = match UserGroups::from_network(identity) {
        Ok(ug) => ug,
        Err(e) => {
            eprintln!("Failed to fetch user_groups: {e}");
            return;
        }
    };

    let groups = user_groups.groups();
    let communities = user_groups.communities();
    let legacy = user_groups.legacy_groups();

    println!("Groups for account {}:", identity.account_id);
    println!();

    if groups.is_empty() && communities.is_empty() && legacy.is_empty() {
        println!("  (no groups found — config is empty or no dump was loaded)");
        return;
    }

    if !groups.is_empty() {
        println!("  Closed groups (v2): {}", groups.len());
        for g in &groups {
            let status = match (g.invited, g.removed_status) {
                (true, _) => " [invited]",
                (_, 1) => " [kicked]",
                (_, 2) => " [destroyed]",
                _ => "",
            };
            println!("    {} — {}{}", g.id, if g.name.is_empty() { "(unnamed)" } else { &g.name }, status);
        }
        println!();
    }

    if !communities.is_empty() {
        println!("  Communities: {}", communities.len());
        for c in &communities {
            println!("    {}/{}{}",
                c.base_url,
                c.room,
                if c.invited { " [invited]" } else { "" },
            );
        }
        println!();
    }

    if !legacy.is_empty() {
        println!("  Legacy groups (v1): {}", legacy.len());
        for g in &legacy {
            println!("    {} — {}{}",
                g.session_id,
                if g.name.is_empty() { "(unnamed)" } else { &g.name },
                if g.invited { " [invited]" } else { "" },
            );
        }
    }
}
