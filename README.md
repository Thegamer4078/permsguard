# PermsGuard

**Security scanner plugin for Minecraft servers running [LuckPerms](https://luckperms.net)** — live detection of dangerous wildcards, inherited bypasses and forgotten admin privileges.

```text
[PermsGuard] Scan completed in 412 ms - 6 groups | 4 users | 33 permission nodes
[PermsGuard] SECURITY SCORE: 10/100 (F)
[PermsGuard] CRITICAL 10  HIGH 11  MEDIUM 8  LOW 0
[PermsGuard] [CRITICAL] group 'vip' -- worldedit.*
[PermsGuard]     Path: default -> vip -> worldedit.*  [inherited]
[PermsGuard]     FIX: /lp group vip permission unset worldedit.*   <- click to copy
```

No exports, no external tools: the plugin reads LuckPerms **live** — groups, users (including offline ones), contexts, expiries and the whole inheritance tree.

## Features

| Rule | What it detects | Severity |
|---|---|---|
| Wildcards | `*`, `minecraft.*`, `worldedit.*`, `essentials.*`, `luckperms.*` ... incl. sub-wildcards | CRITICAL |
| Negation-aware | `essentials.*` + `-essentials.ban` → still flagged, exceptions listed | CRITICAL |
| Inherited privileges | every group/user receiving a dangerous node **via the inheritance tree, with the exact path** (`default -> vip -> builder -> worldedit.*`) | as source |
| Admin keywords | `op`, `stop`, `reload`, `ban`, `gamemode`, `give`, `bypass`, `lp`, `plugman`, `spark`, ... | HIGH |
| Forgotten admins | critical nodes assigned **directly to single users** | HIGH/CRITICAL |
| Expired nodes | temporary permissions already expired but still stored | MEDIUM |
| Context policy | sensitive perms granted globally when policy expects world/server scoping | LOW/MEDIUM |
| Group weights | non-staff groups outweighing staff groups | LOW/MEDIUM |
| Cycles | circular group inheritance | MEDIUM |

Plus:

- **`/permsguard scan`** — full audit with a **0–100 Security Score** (letter grade), findings grouped by severity, **clickable `/lp` fix commands** in chat
- **Realtime alerts** — the instant someone sets a dangerous node (`/lp group vip permission set worldedit.* true`), every admin online gets an alert with the fix command
- **Scheduled scans** — automatic audit every N hours; admins notified when the score drops
- **Reports on file** — every scan saves Markdown + JSON to `plugins/PermsGuard/reports/`
- **Whitelist & trusted groups** — zero false positives on purpose-accepted permissions
- **CI-friendly** JSON reports and a GitHub Actions workflow

## Compatibility

| | |
|---|---|
| Server | **Paper / Spigot / Purpur 1.20.x → 26.x** (compiled against the 1.20.4 API with Java 17 bytecode) |
| Dependency | **LuckPerms 5.4+** (soft-depend) |
| Java | 17+ (server runtime) |

> The jar is compiled against the *oldest* supported API (`paper-api 1.20.4`, `maven.compiler.release 17`), so the same artifact loads on old 1.20 servers and on the latest 26.x series. Bump `paper.api.version` in `pom.xml` only if you need newer API symbols.

## Installation

1. Drop `PermsGuard-1.0.0.jar` into your server's `plugins/` folder.
2. Make sure **LuckPerms** is installed.
3. Restart the server. `config.yml` is generated on first run.
4. Run `/permsguard scan`.

## Commands

| Command | Description |
|---|---|
| `/permsguard scan` | Full security audit (offline users included; async) |
| `/permsguard alerts <on\|off\|status>` | Toggle realtime alerts |
| `/permsguard reload` | Reload `config.yml` |
| `/permsguard help` | Help |

**Permissions:** `permsguard.admin` (commands, default: op) · `permsguard.alerts` (realtime alerts, default: op).

Aliases: `/pguard`, `/pg`.

## Configuration

`plugins/PermsGuard/config.yml` (fully commented) mirrors the rule engine:

```yaml
scan:
  include-offline-users: true     # storage-wide search of ALL users

alerts:
  enabled: true
  min-severity: HIGH              # minimum severity for realtime alerts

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
  dangerous-wildcards: ['*', 'minecraft.*', 'luckperms.*', 'worldedit.*', 'essentials.*', ...]
  generic-wildcard-severity: HIGH
  admin-keywords: [op, stop, reload, ban, gamemode, give, bypass, lp, plugman, spark, ...]
  whitelist:
    # - subject: mod
    #   node: "essentials.gamemode"
    #   reason: "Mods need /gamemode for events"
  context-policy:
    - pattern: 'worldedit.*'
      severity: MEDIUM
      require-any-context: true
  expired: {enabled: true, severity: MEDIUM}
  weights-check: true
  cycles: {enabled: true, severity: MEDIUM}

scoring:            # per-severity penalty weights + caps
options:            # propagation depth, path limits, trusted-holder skipping
```

All changes apply live with `/permsguard reload`.

> **Whitelist tip:** a subject-scoped whitelist entry silences that subject only —
> groups/users *inheriting* the node downstream keep being flagged, which is
> exactly what you want.

## How it works

```text
LuckPerms API ──► Snapshots (groups + users incl. offline via storage search)
                     │
                     ▼
               RulesEngine ──► wildcards · keywords · contexts · expiries
                     │           weights · cycles · whitelist · dedup
                     ▼
             GroupGraph (inheritance) ──► transitive propagation with exact paths
                     │
                     ▼
     ScanResult ──► Security Score ──► chat / console / reports/{md,json}
                     │
                     ▼
        AlertListener (NodeAddEvent) ──► realtime warnings to admins
```

The engine works on immutable **snapshots** decoupled from the LuckPerms API —
which is why the whole rule set is covered by plain JUnit tests (no server needed).

## Development

```bash
git clone https://github.com/permsguard/permsguard.git
cd permsguard
mvn package            # -> target/PermsGuard-1.0.0.jar
mvn test               # 48 unit tests (rules, graph, scorer, matcher)
```

Requires JDK 17+. GitHub Actions (`.github/workflows/build.yml`) builds the jar and
uploads it as an artifact on every push.

## The archived CLI

The original **Python CLI** (offline scanner for LuckPerms JSON/YAML exports) is
archived under [`archive/python-cli/`](archive/python-cli/) — it keeps working
standalone (see its `pyproject.toml`). The plugin is the actively developed version.

## Roadmap

- [ ] Web dashboard for reports
- [ ] Diff mode (only show findings that appeared since the last scan)
- [ ] PlaceholderAPI expansion (`%permsguard_score%`)
- [ ] Update-checker

## License

[MIT](LICENSE)
