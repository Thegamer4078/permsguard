<div align="center">

# 🛡️ PermsGuard

**Security scanner for LuckPerms permissions on Minecraft servers**

Find dangerous wildcards, stolen command aliases, forgotten admin grants and
inherited bypasses — before your players do.

[![Build](https://github.com/Thegamer4078/permsguard/actions/workflows/build.yml/badge.svg)](https://github.com/Thegamer4078/permsguard/actions/workflows/build.yml)
![License](https://img.shields.io/badge/license-MIT-blue)
![Java](https://img.shields.io/badge/Java-17+-orange)
![Minecraft](https://img.shields.io/badge/Paper%2FPurpur%2FSpigot-1.20.4%2B-green)
![Tests](https://img.shields.io/badge/tests-59%20passing-brightgreen)

</div>

---

## 🤔 What is this?

On real servers, permission mistakes rarely look dangerous when they are made:

- a "harmless" `worldedit.*` given to VIPs as a perk,
- a `group.vip` parent on `default` so *"everyone gets the benefits"*,
- a `luckperms.user.permission.set` dropped on a friend's account during debugging,
- a temp-ban node that expired two years ago and is still in storage.

Each one is invisible in-game until it is exploited. **PermsGuard is a static,
offline audit**: no plugin installation on production needed, no server access
required — just LuckPerms data.

```text
====================================================================================================
  PermsGuard v1.0.0 - Minecraft Permission Security Report
====================================================================================================
  File     : examples/sample_luckperms_export.json
  Scope    : 6 groups | 4 users | 33 permission nodes
  SCORE    : 10/100 (F)
  Counts   : CRITICAL 10 | HIGH 11 | MEDIUM 7 | LOW 0
====================================================================================================

  CRITICAL (10)
  --------------------------------------------------------------------------------------------------
  [6] group 'default' -- worldedit.*
        Contexts: (global)
        Path    : default -> vip -> worldedit.*   [inherited]
        Risk    : A wildcard grants every current and future sub-permission of this
        namespace, including moderation and admin commands added later by plugin updates.
        Fix     : /lp group vip permission unset worldedit.*
```

> 💡 **Every finding comes with the exact `/lp` command to fix it** — and for
> inherited findings, the fix points at the *source* group, so the problem
> disappears for everyone downstream at once.

## ✨ Features

| Rule | What it detects | Severity |
|---|---|---|
| 🃏 **Wildcards** | `*`, `worldedit.*`, `essentials.*`, `luckperms.*` — including sub-wildcards | 🔴 CRITICAL |
| 🚫 **Negation-aware** | `essentials.*` + `-essentials.ban` → still flagged, exceptions listed | 🔴 CRITICAL |
| 🌳 **Inheritance propagation** | every group/user receiving a dangerous node, **with the exact path** | as source |
| 🗝️ **Admin keywords** | `op`, `stop`, `reload`, `ban`, `gamemode`, `give`, `bypass`, `lp`, `spark`, … | 🟠 HIGH |
| 🫥 **Forgotten admins** | critical nodes assigned **directly to single users** | 🟠 HIGH |
| ⏰ **Expired nodes** | temporary permissions already expired but still stored | 🟡 MEDIUM |
| 🌍 **Context policy** | sensitive perms granted globally when policy expects world/server scoping | 🟡 MEDIUM |
| ⚖️ **Group weights** | non-staff groups outweighing staff groups | 🟡 MEDIUM |
| ♻️ **Inheritance cycles** | circular group parents | 🟡 MEDIUM |
| 🔌 **RCON audit integration** | reads [RconGuard](https://github.com/Thegamer4078/rconguard) audit logs and reports blocked/dangerous remote commands | 🟠/🟡 |

Plus a **0–100 Security Score** with letter grade, three output formats
(terminal / JSON / Markdown), whitelisting to silence known-good findings, and
realtime alerts when dangerous nodes are added.

## 📦 Installation tutorial

### Requirements

| | |
|---|---|
| Server | Paper / Purpur / Spigot **1.20.4+** (tested on 1.20.4 and 1.21.1) |
| Java | **17+** (21 recommended) |
| Dependency | [LuckPerms](https://luckperms.net) **5.4+** installed |

### Step-by-step

**1 — Get the jar**

- ⬇️ *Easiest*: open the [Actions tab](https://github.com/Thegamer4078/permsguard/actions),
  click the latest **Build** run, download the `PermsGuard-jar` artifact.
- 🔨 *From source*: `mvn package` → `target/PermsGuard-1.0.0.jar`.

**2 — Install it**

```text
your-server/
└── plugins/
    ├── LuckPerms.jar        ← must already be here
    └── PermsGuard-1.0.0.jar ← drop it here
```

**3 — Restart the server**

The plugin enables after LuckPerms and prints:

```text
[PermsGuard] PermsGuard enabled - run /permsguard scan for a security audit.
```

**4 — Run your first scan**

In the console, or in game as an operator:

```text
/permsguard scan
```

You get the colored report in chat/console, and Markdown + JSON files in
`plugins/PermsGuard/reports/`.

**5 — Fix and re-scan**

Apply the `Fix` commands it suggests (clickable in chat), then scan again and
watch the score climb. 📈

## ⌨️ Commands

All commands require the permission `permsguard.admin` (default: **op**).

### `/permsguard scan`

Full audit: every group and user is checked against all rules. Output is sent
to you (chat shows the top findings with **clickable fix commands**; console
gets everything) and reports are saved to disk.

```text
/permsguard scan
[PermsGuard] Scan completed in 17 ms - 6 groups | 4 users | 33 permission nodes
[PermsGuard] SCORE    : 10/100 (F)
[PermsGuard] Counts   : CRITICAL 10 | HIGH 11 | MEDIUM 7 | LOW 0
[PermsGuard] [CRITICAL] group 'vip' -- worldedit.*
[PermsGuard]     FIX: /lp group vip permission unset worldedit.*
```

> 💡 In chat, click the green **FIX** line to pre-fill the `/lp` command.

### `/permsguard alerts <on|off|status>`

Realtime alerts: the instant someone runs
`/lp group vip permission set worldedit.* true`, every admin online sees the
alert with the fix — no scan needed.

```text
/permsguard alerts status
[PermsGuard] Realtime alerts are currently ON
```

### `/permsguard reload`

Reloads `config.yml` after you edit it. Invalid configurations are rejected
and the previous one stays active.

### Permissions

| Permission | Grants | Default |
|---|---|---|
| `permsguard.admin` | all `/permsguard` commands | op |
| `permsguard.alerts` | receive realtime alerts | op |

## ⚙️ Configuration

`plugins/PermsGuard/config.yml` (fully commented). The most useful keys:

```yaml
rules:
  trusted-groups: [admin, owner, console]  # dangerous nodes are EXPECTED here
  dangerous-wildcards: ['*', 'worldedit.*', 'essentials.*', 'luckperms.*', ...]
  admin-keywords: [op, stop, reload, ban, give, bypass, lp, ...]

  whitelist:                    # silence known-good findings
    - subject: mod
      node: "essentials.gamemode"
      reason: "Mods need /gamemode for events"

  context-policy:               # sensitive perms must be scoped
    - pattern: 'worldedit.*'
      require-any-context: true

alerts:
  min-severity: HIGH            # realtime alert threshold

scan:
  include-offline-users: true   # audit every player, even offline
```

<details>
<summary><b>🗂️ Full default config</b> (click to expand)</summary>

```yaml
scan:
  include-offline-users: true

alerts:
  enabled: true
  min-severity: HIGH

scheduled:
  enabled: true
  interval-hours: 12
  announce-on-worse-score: true

reports:
  save: true
  formats: [markdown, json]

rules:
  trusted-groups: [admin, owner, console, senior-admin]
  low-trust-groups: [default, guest, member, vip]
  dangerous-wildcards: ['*', 'minecraft.*', 'bukkit.*', 'spigot.*', 'paper.*',
                        'luckperms.*', 'worldedit.*', 'essentials.*', 'plugin.*']
  generic-wildcard-severity: HIGH
  admin-keywords: [op, deop, stop, restart, reload, ban, unban, whitelist,
                   gamemode, give, execute, commandblock, command_block, lp,
                   luckperms, bypass, exempt, override, admin, staff, console,
                   plugman, spark, timings]
  whitelist: []
  context-policy:
    - pattern: 'worldedit.*'
      severity: MEDIUM
      require-any-context: true
    - pattern: 'luckperms.*'
      severity: MEDIUM
      require-any-context: true
  expired: {enabled: true, severity: MEDIUM}
  weights-check: true
  cycles: {enabled: true, severity: MEDIUM}

scoring:
  weights: {CRITICAL: 12, HIGH: 7, MEDIUM: 3, LOW: 1}
  caps:    {CRITICAL: 40, HIGH: 30, MEDIUM: 20, LOW: 10}

options:
  skip-findings-on-trusted-holders: true
  flag-inherited-on-trusted-subjects: false
  propagate-severities: [CRITICAL, HIGH]
  max-inheritance-paths-per-node: 25
  max-inheritance-depth: 10
  max-user-findings-per-node: 50
```

</details>

## 🔗 Integration with RconGuard

PermsGuard pairs with [RconGuard](https://github.com/Thegamer4078/rconguard)
— the runtime firewall for RCON and webhooks. Enable the audit reader and the
security scan will include remote-command findings straight from RconGuard's
log:

```yaml
rcon-audit:
  enabled: true
  path: "../RconGuard/logs/audit-2026-12-25.jsonl"   # today's RconGuard log
```

```text
[PermsGuard] [MEDIUM] rcon_blocked_attempt - client 127.0.0.1 - "op Hacker"
```

## 📊 Security Score

| Severity | Cost per finding | Max total cost |
|---|---:|---:|
| 🔴 CRITICAL | −12 | −40 |
| 🟠 HIGH | −7 | −30 |
| 🟡 MEDIUM | −3 | −20 |
| ⚪ LOW | −1 | −10 |

`Score = 100 − penalty`, clamped to 0–100. Caps per severity class mean a
single category can never zero the score alone. Grades: **A** ≥ 90, **B** ≥ 75,
**C** ≥ 60, **D** ≥ 40, **F** below.

```mermaid
flowchart LR
    A[LuckPerms live data] --> B[Immutable snapshots]
    B --> C{Rules engine}
    C --> D[wildcards · keywords · contexts]
    C --> E[expiries · weights · cycles]
    C --> F[whitelist · dedup]
    D & E & F --> G[ScanReport]
    G --> H[Score 0-100]
    G --> I[reports: chat / console / md / json]
    B --> J[NodeAddEvent listener]
    J --> K[⚡ realtime alerts]
```

## ❓ FAQ

<details>
<summary><b>Is the plugin safe to leave running?</b></summary>

Yes — it never modifies permissions. It only reads LuckPerms data, listens to
events and writes report files.
</details>

<details>
<summary><b>I found a conflict with a finding — it's intentional!</b></summary>

Add it to `rules.whitelist` (node-only applies everywhere; `subject:`-scoped
only silences that subject — downstream groups keep being flagged, which is
usually what you want).
</details>

<details>
<summary><b>Does it work without LuckPerms?</b></summary>

No — PermsGuard is built around LuckPerms data and disables itself if
LuckPerms is missing.
</details>

<details>
<summary><b>Can it scan a server it's not installed on?</b></summary>

Yes: point `rcon-audit`-style offline analysis at LuckPerms storage files
(`storage-method: yaml`) or a combined JSON export — see the archived
Python CLI in `archive/python-cli/`.
</details>

## 🛠 Building from source

```bash
git clone https://github.com/Thegamer4078/permsguard.git
cd permsguard
mvn package     # -> target/PermsGuard-1.0.0.jar (Java 17)
mvn test        # 59 unit tests
```

## 🗺 Roadmap

- [ ] Web dashboard for reports
- [ ] Diff mode (`scan --compare old.json`)
- [ ] Other permission plugins (PEX, UltraPermissions)
- [ ] HTML report

## 🤝 Family

| Plugin | Role |
|---|---|
| 🛡️ **PermsGuard** (this repo) | audits *what permissions exist* |
| 🔒 [RconGuard](https://github.com/Thegamer4078/rconguard) | guards *who can send commands* (RCON/webhook firewall) |
| 🧭 [CmdConflictDetector](https://github.com/Thegamer4078/cmdconflictdetector) | detects *command/alias conflicts* between plugins |

## 📄 License

[MIT](LICENSE)
