<h1 align="center">🦉 OFuzzX</h1>

<p align="center"><b>HTTP Parameter &amp; Path Fuzzer</b><br/>
template · markers · mutations · anomaly scoring · recursion · reflection · error signatures · baseline</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OFuzzX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Fuzz only targets you own or have written permission to test. OFuzzX is detection-only and rate-limited by design. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library (urllib) · no runtime dependencies.

OFuzzX is a focused **HTTP fuzzer** for paths and parameters. You give it a URL
template with a `FUZZ` marker (or let it auto-detect parameters); it expands an
embedded or file wordlist, applies a **mutation engine** (encoding, case,
null-byte and other detection-only transforms), and sends requests through a
threaded runner governed by a **token-bucket rate limiter**. Responses are
**baseline-calibrated and scored** for anomalies, with **reflection** and
**error-signature** heuristics flagging interesting hits, optional **light
recursion** into discovered paths, and TXT / CSV / JSON reports. It covers path,
parameter, header and body fuzzing, plus quick-scan, single-request, mutation
preview and wordlist viewer modules.

## 💭 Why I built this

General-purpose fuzzers drown you in 200s and leave the scoring to your eyes. I
wanted something that calibrates a baseline first, scores every response against
it, and surfaces only the anomalies — with reflection and error-signature
detection built in, a rate limiter so it stays polite, and a mutation engine
that's strictly detection-only. Markered templates, light recursion, and clean
TXT/CSV/JSON reports round it out, all on the standard library.

## ✨ Features

- **Template + `FUZZ` markers**, or auto-detect parameters
- **Fuzz targets** — path, parameter, header, body
- **Mutation engine** — encoding, double-encode, case, null-byte, … (detection-only)
- **Baseline calibration** + response **anomaly scoring**
- **Reflection** detection and **error-signature** heuristics
- **Threaded** runner with a **token-bucket rate limiter**
- **Light recursion** into discovered paths
- Quick scan, single-request test, mutation preview, wordlist viewer
- Reports: **TXT · CSV · JSON**; `--self-test` offline sanity check
- Interactive menu TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OFuzzX.git
cd OFuzzX
pip install .          # installs the `OFuzzX` command
# or: python3 -m ofuzzx
```

## 🚀 Usage

```bash
OFuzzX                                                  # interactive menu
OFuzzX -u 'https://host/FUZZ' -w words.txt               # path fuzz
OFuzzX -u 'https://host/?id=FUZZ' --marker FUZZ --json    # parameter fuzz
OFuzzX -u 'https://host/FUZZ' --mutate --depth 2          # mutations + recursion
OFuzzX --list-wordlists
OFuzzX --self-test                                        # offline sanity check
```

## 🗂️ Project layout

A Python package (`ofuzzx/`): `colour_design_system`, `banner`, `ui_primitives`,
`config`, `wordlists`, `wordlist_loading`, `mutation_engine`, `url_template`,
`rate_limiter`, `http_fetch`, `error_signatures`, `reflection`,
`baseline_scoring`, `hit_model`, `fuzz_runner`, `recursion`, `result_rendering`,
`report_export`, `save_clipboard`, `interactive_helpers`, `common_job_config`,
the per-mode module files (`module_path_fuzz`, `module_param_fuzz`,
`module_header_fuzz`, `module_body_fuzz`, `module_quick_scan`,
`module_single_request`, `module_mutation_preview`, `module_wordlist_viewer`,
`module_settings`, `module_about`, `module_help`), `plan_display`, `self_test`,
`main_menu`, `cli_non_interactive_mode` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
