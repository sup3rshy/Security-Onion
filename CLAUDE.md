# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo is

A university project (UIT NT204, group 10) that demonstrates **Security Onion 3.4** (Suricata, Zeek, PCAP, Elastic Agent/Fleet, SOC console) as an IDS/NSM platform. It is **documentation plus lab scripts**, not an application: there is no build system, test suite, or linter. Content is written in **Vietnamese** — keep new docs/comments in Vietnamese and match the existing tone (ATT&CK mapping, "câu hỏi cần trả lời", Hunt queries, evidence checklists).

Contributors are credited in the top-level `Readme.md` (Nhan_laptop, Lvy-H, Supershy). The scenarios kept in this repo target KVM/libvirt + Docker (S1, S5, S6) and VMware Workstation (S2–S4, S7).

Implemented and verified: **S1, S5, S6** (KVM/libvirt); **S2, S3, S4** (VMware Workstation lab, `src/scenarios/s2|s3|s4/`); **S7** (VMware lab + WSL2 attacker, HFS 2.3m CVE-2024-23692 → BYOSI Bun → C2 Havoc; `src/scenarios/s7/`, added 2026-12-27, chạy tới session C2; discovery/exfil chưa chạy). Các lab VMware dùng dải `192.168.100.0/24` + `192.168.182.0/24` — đừng giả định `lab-*.sh` của KVM áp dụng được.

## Layout

- `Readme.md` — the main report: Security Onion overview, tech stack, architecture (inline vs out-of-band), the seven implemented scenarios with their diagrams, ATT&CK/data-source summary table, and the first out-of-band run (Appendix A, `tc mirred` on libvirt `vnet*` taps).
- `src/scenarios/s1|s2|s3|s4|s5|s6|s7/` — one directory per scenario, each with a `readme.md` (walkthrough, SOC/Hunt queries, verified vs. not-yet-verified table). Each also holds `doc-4.N.md` (see "Word report" below) and an `evidence/` folder.
- `assets/` — diagrams referenced by `Readme.md`. `topology_lab.png/.svg` is an **outdated** S1 diagram (says Kali, `vnet5`, `rocky9`) and is not used; the current diagrams are `s1-topology.*`, `s5-topology.svg`, `s6/evidence/s6-01-topology.png`.
- `Security-Onion-IDS-Project-refer-project/` — a copy of a reference project from another group, git-ignored. Treat it as read-only reference material, not part of this project.
- `.gitignore` excludes `*.pcap`, `*.pcapng`, `*.log`, `*.tar.gz`, `*.iso`, `*.mp4`, `*.pptx`, `*.docx`, `*.pdf`, `*.xlsx`, `file_iso/`, `.keys/`, `.agent/`, `.env`, `node_modules/`, `*.exe`, `*.bin`, `*.dll` (some of these files are present in the tree but never committed). `file_iso/` holds the 13 GB Security Onion ISO.

The old `scenarios_step_by_step.md`, `scenarios_report.md` and `technology-docs.md` were deleted; they exist only in git history and described an outdated two-segment `br-ext`/`br-int` design. Do not link to them or assume they exist.

## Two lab architectures (the key thing to understand)

1. **Inline, containers (S5 and S6).** Only Security Onion is a VM. Each container gets its **own** zero-IP host bridge `br-<name>` with a veth from the container and one hot-plugged virtio NIC of the SO VM. Inside the VM all those NICs are enslaved into `br-inline` (L2, no IP), so SO acts as a switch and every frame between any two containers passes through it. A `tc mirred` filter on each NIC's **ingress only** (egress would double-count) copies frames to veth `tap-s0`; its peer `tap-s1` is added to `bond0`, the sniffing interface read by Suricata/Zeek/PCAP. All containers share `10.10.0.0/24`; SO management stays on `192.168.122.10` (`enp1s0`), separate from the data path. Containers run with `--network none` so nothing bypasses the sensor via the Docker bridge. "Inline" means **in-path, still IDS** (alert, not drop) — SO has no official IPS mode. Putting two containers on the *same* `br-<name>` deliberately makes them invisible to the sensor (control experiment). Each container's `eth1` needs `ethtool -K eth1 tx off`, otherwise Zeek drops DNS/HTTP content (bad checksums).
2. **Out-of-band (S1).** SO sniffs a mirror. KVM: `tc filter ... matchall action mirred egress mirror dev <so-sniff-tap>` from the target's `vnet*` tap (Metasploitable `vnet2` → SO sniff NIC `vnet1`, libvirt net `lab-net` `192.168.100.0/24`).

Keep IP/MAC assignments consistent across files: `10.10.0.10` attacker, `.20` web, `.21` db, `.53` dns, `.30` sshhost (plus `192.168.122.30` on its management NIC); NIC MACs `52:54:00:5a:00:{10,20,21,53}` and `…:30` for sshhost. The MAC list is duplicated in `s5/lab-host.sh` and `s5/lab-so.sh` and **must stay in sync** (and `…:30` with `s6/lab-host.sh`); `lab-so.sh` finds NICs by MAC, never by `enpXsY` name. The SO libvirt domain is `securityonion` (the old install was `rocky9`); pass it with `DOMAIN=`.

## Scenario 5 commands (`src/scenarios/s5/`)

Requires a running SO VM (libvirt domain `securityonion`), Docker, and sudo for `ip`/`iptables`/`nsenter`. Do not run these against a machine that is not the lab host — they add bridges, iptables rules and NICs. The SO VM needs the `tc` command (`sudo dnf install -y iproute-tc`).

```bash
DOMAIN=securityonion ./lab-host.sh up|down|status   # on the host: image, br-* bridges, hot-plug NICs, containers, veths
sudo ./lab-so.sh up|down|status     # inside the SO VM: br-inline, tc mirror, tap-s0/s1, bond0 (not reboot-persistent; re-run after reboot)
./generate-traffic.sh [icmp|tcp|dns|http]   # harmless traffic with SO-LAB markers
```

Both lab scripts are idempotent (safe to re-run). `local.rules` holds three Suricata rules (SID 1000501–1000503) that match only `SO-LAB-*` markers; they are added by hand via SOC → Detections, not deployed by script. One `so-lab` alpine image serves all four containers; role is set by the `docker run` command in `lab-host.sh`. `video/` rebuilds a demo video from `captures/` and `soc/` (mp4 and frames are git-ignored).

## Scenario 6 commands (`src/scenarios/s6/`)

Builds on the S5 lab (needs `br-inline`, the `attacker` container and `sudo ./lab-so.sh up` in the VM). Adds container `sshhost` (`10.10.0.30`, NIC MAC `52:54:00:5a:00:30`) with two NICs: `eth1` on the data path through the sensor, `eth2` on `virbr0` (`192.168.122.30`) so the Elastic Agent reaches Fleet without crossing the sensor.

```bash
DOMAIN=securityonion ./lab-host.sh up|down|status   # host: so-lab-ssh image, br-sshhost, NIC, sshhost, two veths
./lab-agent.sh fetch|enroll|status|stop|start      # agent 9.4.8 from SO (/nsm/elastic-fleet/artifacts) in `container` mode, no systemd
./simulate-session.sh                              # one successful key-based SSH session, marker SO-LAB-S6
```

The firewall needs `sudo so-firewall includehost elastic_agent_endpoint 192.168.122.30 --apply` in the SO VM. The `sshhost` image must be **Ubuntu**, not Debian 12/13: SO's System policy treats those as journald hosts and skips `/var/log/auth.log`. `.keys/` and `.agent/` (keys, agent tarball, enrollment token) are git-ignored — never commit them. The MAC `…:30` is an optional entry in `s5/lab-so.sh`; keep it in sync with `s6/lab-host.sh`.

`simple.md` is the **presentation version** (six beats: send secret `SO-LAB-S6-SECRET-42` over SSH, Host view `system.auth`, Network view `zeek.conn`/`zeek.ssh`, PCAP grep = 0, HTTP control). `slide/build_slide_simple.js` builds `s6-slide-simple.pptx` (git-ignored). For packet captures that need no sudo, run `tcpdump` inside the `attacker` container on `eth1`. `s6/readme.md` is older and still references files that no longer exist (`poc.md`, `transcripts.md`, `RECORD.md`, `s6-slide.pptx`, `evidence/*.txt`); treat `simple.md` and `doc-4.3.md` as the current source.

## Word report (`doc-4.N.md`)

The group report is a Word document (`NT204.P21.ANTT_G12-A32-SecurityOnion.docx`, on SharePoint, not in git). Chapter 4 holds one section per scenario: **4.1 = S1** (`s1/doc-4.1.md`), **4.2 = S5** (`s5/doc-4.2.md`), **4.3 = S6** (`s6/doc-4.3.md`), **4.4 = S2** (`s2/doc-4.4.md`), **4.5 = S3** (`s3/doc-4.5.md`), **4.6 = S4** (`s4/doc-4.6.md`), **4.7 = S7** (`s7/doc-4.7.md`). Each draft is the source text; the last section "Ghi chú cho người duyệt" is not for the report. Figures are numbered `Hình 4.1…`, `Hình 4.2-n`, `Hình 4.3-n` and the PNG/JPG named `s5-NN-…` / `s6-NN-…` in `evidence/` match the figure number. Rules for report text:

- **Do not name the lab scripts** (`lab-host.sh`, `lab-so.sh`, `generate-traffic.sh`, `lab-agent.sh`, `simulate-session.sh`). Say "ta thiết lập" and list the components or the underlying commands (`docker`, `ip`, `tc`, `so-firewall`).
- Terminal figures are re-rendered from real command output (not screenshots); SOC figures are real screenshots. Say so in the reviewer notes.

## Conventions when editing scenarios

- Each scenario readme keeps a **verified vs. not-yet-verified** section; only claim something works (e.g. `zeek.dns`, Suricata alert, PCAP pivot, fail-closed) when there is evidence, and record the date. Update that section when verifying something.
- Hunt queries use Security Onion 3.4 field names (`event.dataset:"zeek.conn"`, `source.ip`, `destination.port`); the default Hunt query only shows Elastic Agent logs, so scenario docs tell readers to override it. Use `| table <fields>` to choose columns and the `rt=1&rtu=hours` URL parameters for the time range.
- SO firewall: use `so-firewall includehost <hostgroup> <CIDR> --apply` (the old `so-allow` is gone). Lab agent installs use `--insecure` due to self-signed certs.
- Traffic generators must stay non-destructive and use identifiable markers (`SO-LAB-*`) so rules and Hunt queries match only lab activity.
