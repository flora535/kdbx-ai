# KDBX AI

**Let your AI agent sign in with KeePass.**

> “Use my work GitHub account to review this pull request.”

When your agent hits a sign-in page, you usually have to take over or give it your credentials. With `kda`, you can tell it which account to use and keep the password out of chat.

- **Pick an account.** Your agent searches the local `.kdbx` vaults you authorize. It can pick the GitHub entry in your Work vault by its title, group, and domain without reading the stored username or password.
- **Sign in.** Your agent passes the vault and entry IDs to `kda login`. KDBX AI fills and submits the form on a site you've configured, then reports the result without printing the credentials.
- **Continue in the same tab.** On macOS, `--handoff codex` temporarily disables the Codex Chrome extension during sign-in. KDBX AI checks the page before handing the tab back to Codex.

**The KDBX AI Chrome extension is still in development.** On macOS, you need it for browser sign-in. You can search your vaults without it.

> [!IMPORTANT]
> An agent that can inspect the page's DOM can read the page contents, **including a password while it's in a form field**, even when you see only dots. The Codex handoff pauses only the Codex extension. Other browser tools may still have access. After sign-in, the agent can read private pages and take actions as you.

![KDBX AI setup complete on macOS](docs/images/setup.png)

## Install

**macOS:** Apple Silicon, macOS 13 or later. Browser logins require Google Chrome.

### Homebrew · macOS

```sh
brew install flora535/tap/kdbx-ai
kda
```

### Shell script · macOS or Linux

```sh
curl -fsSL https://raw.githubusercontent.com/flora535/kdbx-ai/main/install.sh | bash
```

Run the script without `sudo`. It requests administrator access when needed. On macOS, installation continues into setup. On Linux, use Ubuntu 24.04 on x86_64 with Python 3.12 and follow the Linux setup steps below.

## Get started on macOS

Run `kda` to open the setup wizard.

1. Choose an existing `.kdbx` file or create a new vault.
2. Enter its master password to authorize background unlock through Keychain.
3. To try the Chrome extension (still in development), open `chrome://extensions`, enable **Developer mode**, and choose **Load unpacked**. Select `/Library/Application Support/KDBX AI/extension`.

If you stop before finishing, run `kda` again to resume. To connect another vault, choose **Add a vault** from the ready screen.

## Use

```sh
kda                              # Open setup or manage vaults
kda vaults                       # List vault IDs and access status
kda entries                      # Search all authorized vaults
kda entries --query github       # Find matching accounts
kda entries --vault VAULT_ID     # Search one vault
kda status                       # Check the background service
kda --help                       # Show available commands
```

`kda entries` returns JSON. If two accounts look alike, give them distinct titles in KeePass. Keep secrets out of titles and group names because your agent can read them.

### Sign in on macOS

Configure the site's login form first. The example below uses a site named `example`. Use `vault_id` and `id` from the **same search result** for `--vault` and `--entry`.

If the Codex Chrome extension is enabled, use the handoff option.

```sh
kda login example --vault VAULT_ID --entry ENTRY_ID --handoff codex
```

If the Codex extension is absent or disabled, omit `--handoff codex`.

```sh
kda login example --vault VAULT_ID --entry ENTRY_ID
```

CAPTCHAs and additional account verification may still require your attention.

<details>
<summary><strong>Configure a website · macOS</strong></summary>

Save a site configuration as `sites.local.json`. Replace these example URLs and CSS selectors with the site's actual login form. Keep the account's username and password in your vault, with its URL set to the same website.

```json
{
  "example": {
    "steps": [{
      "url": "https://example.com/login",
      "post_url": "https://example.com/session",
      "fields": {
        "username": "#username",
        "password": "#password"
      },
      "submit": "button[type=submit]"
    }],
    "success_url": "https://example.com/account",
    "success_selector": "#account"
  }
}
```

Run setup with the new configuration, authorize the vault again, then reload the extension in Chrome.

```sh
kda setup --config "$PWD/sites.local.json"
```

</details>

## Update

```sh
kda update
```

If you installed with Homebrew, you can also update directly through Homebrew.

```sh
brew update
brew upgrade flora535/tap/kdbx-ai
kda
```

If an update needs fresh Keychain authorization, setup guides you through it. Reload the Chrome extension after updating.

<details>
<summary><strong>Linux setup</strong></summary>

The interactive wizard and Keychain integration are macOS features. On Linux, use the shell installer, then register an existing vault for the Linux user that will run your agent. Replace `AGENT_USER` with that existing account.

```sh
sudo /opt/kdbx-ai/current/venv/bin/python -m kdbx_ai.linux_enroll \
  --vault /path/to/vault.kdbx --client-user AGENT_USER

sudo install -m 644 /opt/kdbx-ai/current/deploy/kdbx-ai.service /etc/systemd/system/
sudo install -m 644 /opt/kdbx-ai/current/deploy/kdbx-ai.socket /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kdbx-ai.socket
```

Run `kda vaults` and `kda entries` as the agent user. Repeat enrollment to add another vault.

On Linux, `kda login` takes a site configuration file and requires a new file path for `--state`. Keep the state file private. It can contain cookies that grant access to the account.

</details>

## License

Unless otherwise noted, KDBX AI is licensed under the [GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`).

The native vault helper incorporates [KeePassXC](https://github.com/keepassxreboot/keepassxc/blob/2.7.12/README.md#license) code under GPLv3. The [browser form helper](kdbx_ai/keepassxc-form.mjs) is adapted from KeePassXC-Browser and remains under [GPL-3.0-only](kdbx_ai/keepassxc-browser.LICENSE). Other third-party code retains its original license.
