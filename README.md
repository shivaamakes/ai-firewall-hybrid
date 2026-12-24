# AI Hybrid Firewall (v2)

A Linux prototype network defence tool. It captures live packets, groups them into **flows (connections)**, scores each flow with
a **supervised DNN** (known attacks) and an **autoencoder** (unusual / possible zero-day traffic), then logs the decision, **rate-limits or
blocks** repeat offenders through nftables, raises alerts and shows everything in a Streamlit SOC dashboard. A separate rule engine
adds SYN/UDP/ICMP flood, port-scan and oversized-packet detection, and Suricata alerts can be ingested.

> \*\*What changed in v2:\*\* v1 trained on 41 connection-level KDD features but fed the models single-packet values (9 features, the
> rest zero, mismatched text labels), so live traffic was flagged as "unusual" almost 100% of the time. v2 builds real flow records
> (`flow\_table.py`), trains on exactly the features a network sensor can compute (`train\_models.py`, `fw\_features.py`) and
> fixes the surrounding issues (see CHANGES below).

## Quick start

```bash
python3 -m venv env \&\& source env/bin/activate
pip install -r requirements.txt
sudo apt install nftables                      # enforcement only; dry-run works without it

python test\_firewall.py                        # environment self-check
python replay\_demo.py                          # synthetic benign + attack traffic through the full pipeline (no root)
python -m unittest discover -s tests -v        # 16 end-to-end tests
python ids\_ips\_monitor.py --test               # rule-engine self-test (real detections, exit code 1 on failure)

# live (needs root for capture + nftables). Start with --dry-run to just watch:
sudo -E $(which python) packet\_sniffer.py --dry-run
sudo -E $(which python) packet\_sniffer.py      # enforcing: blocks expire after 1 h, quarantined sources are rate-limited

streamlit run soc\_dashboard.py                 # live dashboard on the sensor's CSV log
streamlit run app.py                           # offline analyser: upload a .pcap or flow CSV
python packet\_sniffer.py --pcap capture.pcap --dry-run
python api.py                                  # control panel on 127.0.0.1:5000 (token printed at start)
```

**Calibrate before trusting alerts:** the shipped autoencoder threshold comes from NSL-KDD (a 1998 lab network). On a quiet,
clean network run `sudo -E $(which python) calibrate\_threshold.py --live 300` (or `--pcap clean.pcap`). This sets the threshold from
*your* normal traffic and is what keeps false alarms low.

## How it works

1. `capture.py` / `packet\_sniffer.py` - Scapy capture (BPF filter, Python fallback if libpcap is missing) or pcap replay.
2. `flow\_table.py` - groups packets into connections and computes the KDD-style features a sensor can see: duration, protocol, service,
TCP state flag (SF, S0, REJ, RSTO, ...), bytes each way, plus 2-second window and last-255-connection host statistics.
3. `fw\_features.py` - feature schema + JSON preprocessing (shared by training and runtime, so they cannot drift apart).
4. `deploy\_firewall.py` - DNN + autoencoder. `P(attack) >= 0.90` -> BLOCK, `>= 0.50` or autoencoder error ratio `> 1` -> QUARANTINE, else ALLOW.
All thresholds live in `ai\_firewall\_models/anomaly\_threshold.json`.
5. `response\_policy.py` - a single odd flow is only logged. A source is **rate-limited** after 5 flagged flows in 10 s and **blocked** after
3 BLOCK flows or 25 flagged flows in 10 s. Own IPs, loopback, multicast and whitelisted hosts are never blocked; outbound flows are observe-only.
6. `nft\_utils.py` - nftables table `ai\_firewall` (input hook): whitelist accept, blocklist drop (entries expire), quarantine rate-limit.
Saved entries are re-applied at startup. All IPs are validated.
7. `soc\_dashboard.py`, `alerting.py`/`alert\_system.py` (Slack/email, secrets via env var), `suricata\_ingest.py`.
8. Rule engine: `ids\_ips\_monitor.py` + `ids\_ips\_engine.py` (flood, port-scan, payload rules). Independent of the AI path.

## Model quality (NSL-KDD, official KDDTest+ split, which contains attack types unseen in training)

||accuracy|precision|recall|F1|
|-|-|-|-|-|
|Supervised DNN|0.8096|0.9678|0.6885|0.8046|
|Autoencoder (threshold at 97th pct of normal)|-|0.9125|0.7956|0.8501|
|Fused decision (anything not ALLOW)|0.8579|0.9147|0.8275|0.8689|

False-positive rate on KDDTest+ normal traffic: **10.2%**. Per-family recall (fused): DoS 96%, Probe 100%,
R2L 34%, U2R 34%. R2L/U2R attacks are mostly visible in payload/login behaviour, which a
metadata-only sensor cannot see, so low recall there is expected. Full details: `ai\_firewall\_models/training\_report.json`.

## Limits (be honest about these)

* Trained on NSL-KDD (old, no modern encrypted traffic). The flow features are computed like KDD's, but not byte-identical; expect to calibrate.
* Real-world validation so far: unit/end-to-end tests with synthetic traffic, a real loopback capture, and real nftables rules. Not yet tested on a
production network or with real attack tools across machines. Do not call it production-ready.
* Passive sensor: the first packets of an attack arrive before the block. Source IPs can be spoofed (blocks expire; whitelist critical hosts).
* Host firewall only (input chain). IPv4 only. No payload inspection or TLS decryption. Per-source logic does not stop distributed attacks.
* Use `attack\_generator.py` only on systems you own or are authorised to test (it refuses public targets unless `--allow-public`).

## CHANGES from v1

Flow-based sensor and retrained models (new) | no code runs on import | thresholds read from config, not hard-coded | QUARANTINE is enforceable
(rate-limit) | repeat-evidence policy instead of one-packet blocks | protected addresses | blocks expire and are re-applied after reboot | IP validation |
rule-engine port-scan implemented, burst-rate detection (seconds not minutes), dead AI loading removed | Flask API: localhost + token, no shell commands |
`app.py` rewritten (the old argmax bug could never report a known attack) | dashboard reads only recent rows | secrets via env var |
`alert\_system.py` had a syntax error (the whole rule monitor could not start) and built shell commands from packet text - rewritten without a shell; the old `--test` mode printed canned "DETECTED" messages - now a real test |
`requirements.txt`, `train\_models.py`, tests added | stale/empty files and the unreliable "production-ready" test report moved to `legacy/`.











HOW TO RUN 



Both guides start from nothing but the downloaded zip. I tested everything on Linux. I have not run it on Windows, so treat the Windows steps as best-effort.



Linux (Kali, Ubuntu, Debian)



1\. Install the tools (once)



bash

sudo apt update

sudo apt install -y python3 python3-venv python3-pip unzip nftables



2\. Unzip and open the project



bash

cd \~/Downloads

unzip ai-firewall-hybrid-v2.zip

cd ai-firewall-hybrid



3\. Create the environment and install packages



bash

python3 -m venv env

source env/bin/activate

pip install -r requirements.txt



This takes a few minutes because TensorFlow is large. Your prompt shows (env) when the environment is active.



4\. Check and run the demo (no root)



bash

python test\_firewall.py

python replay\_demo.py

python -m unittest discover -s tests -v



5\. Dashboard



Open two terminals in the project folder. In the first, create sample data with the control panel:



bash

source env/bin/activate

python api.py



Copy the token it prints, open http://127.0.0.1:5000 in your browser, paste the token and click Simulate attacks. In the second terminal:



bash

source env/bin/activate

streamlit run soc\_dashboard.py



Open http://localhost:8501.



6\. Live mode (root, real blocking)



bash

sudo -E $(which python) packet\_sniffer.py --dry-run          # watch only

sudo -E $(which python) calibrate\_threshold.py --live 300    # on a quiet, normal network

sudo -E $(which python) packet\_sniffer.py                    # enforcing



To see blocking, attack from a second machine or VM:



bash

python attack\_generator.py --target <this-machine's-private-IP> --mode portscan



To undo everything the firewall added: sudo nft delete table inet ai\_firewall



Windows 10/11



1\. Install Python (once)



Go to python.org/downloads and install Python 3.11 or 3.12. TensorFlow does not support the very newest versions on Windows.

In the installer, tick "Add python.exe to PATH" before clicking Install.



2\. Unzip



Right-click ai-firewall-hybrid-v2.zip, choose Extract All, and put it somewhere simple such as C:\\projects.



3\. Open a terminal in the folder



Open the extracted ai-firewall-hybrid folder, click the address bar, type cmd and press Enter.



4\. Create the environment and install packages



bat

python -m venv env

env\\Scripts\\activate

pip install -r requirements.txt



If PowerShell refuses to activate, use cmd as above, or run Set-ExecutionPolicy -Scope CurrentUser RemoteSigned once.



5\. Check and run the demo



bat

python test\_firewall.py

python replay\_demo.py

python -m unittest discover -s tests -v



6\. Dashboard



Open two cmd windows in the folder and run env\\Scripts\\activate in each. In the first run python api.py, copy the token, open http://127.0.0.1:5000, paste the token and click Simulate attacks. In the second run streamlit run soc\_dashboard.py and open http://localhost:8501.



7\. What does not work on Windows



Blocking: nftables is Linux-only, so there is no real blocking. Decisions are only recorded.

Live capture: it needs Npcap from npcap.com (tick "WinPcap API-compatible mode") and a terminal opened with Run as administrator. Then use python packet\_sniffer.py --dry-run.

Real blocking on a Windows machine: use a Linux virtual machine, such as Kali in VirtualBox.

If something goes wrong

python not found: on Linux try python3. On Windows reinstall Python with the PATH box ticked.

TensorFlow fails to install: you probably have an unsupported Python version. On Windows use 3.11 or 3.12.

Dashboard says "Waiting for firewall logs": create data first with the Simulate attacks button, or run the sniffer.

Opening a new terminal later: go back to the project folder and activate the environment again (source env/bin/activate on Linux, env\\Scripts\\activate on Windows).

