"""Small control panel / REST API (v2).

    python api.py          # http://127.0.0.1:5000  (token printed at start, or set FW_API_TOKEN)

Security changes vs v1: listens on localhost only, every request needs the token (header X-API-Token or
?token=), no shell commands are run (the hping3 route is gone; use the built-in synthetic simulator instead).
The sniffer runs as a separate process, so it keeps working if this page is closed.
"""
import csv
import hmac
import os
import secrets
import subprocess
import sys

from flask import Flask, jsonify, request, render_template_string, abort

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = "firewall_logs.csv"
TOKEN = os.environ.get("FW_API_TOKEN") or secrets.token_urlsafe(16)
app = Flask(__name__)
_sniffer = {"proc": None}
_sim_firewall = {}


@app.before_request
def _auth():
    given = request.headers.get("X-API-Token") or request.args.get("token") or ""
    if request.endpoint != "index" and not hmac.compare_digest(given, TOKEN):
        abort(401)


def _tail(path, n):
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    return rows[-n:]


@app.route("/")
def index():
    return render_template_string("""<!doctype html><meta charset=utf-8><title>AI Firewall Control</title>
<body style="font-family:system-ui;margin:1.5rem;max-width:900px">
<h1>AI Firewall Control</h1>
<p>Token: <input id=t type=password size=30> (printed in the terminal where api.py runs)</p>
<p><button onclick="call('POST','/sniffer/start')">Start sniffer (dry-run)</button>
<button onclick="call('POST','/sniffer/stop')">Stop sniffer</button>
<button onclick="call('POST','/simulate/benign')">Simulate benign traffic</button>
<button onclick="call('POST','/simulate/attack')">Simulate attacks</button>
<button onclick="call('GET','/logs')">Refresh log</button></p>
<pre id=o style="background:#111;color:#0f0;padding:.7rem;overflow:auto;max-height:480px">ready</pre>
<script>
async function call(m,u){const r=await fetch(u,{method:m,headers:{'X-API-Token':document.getElementById('t').value}});
document.getElementById('o').textContent=r.ok?JSON.stringify(await r.json(),null,1):('HTTP '+r.status+' (wrong token?)');}
</script>""")


@app.route("/sniffer/status")
def sniffer_status():
    p = _sniffer["proc"]
    return jsonify(running=bool(p and p.poll() is None))


@app.route("/sniffer/start", methods=["POST"])
def sniffer_start():
    p = _sniffer["proc"]
    if p and p.poll() is None:
        return jsonify(running=True, note="already running")
    # Dry-run by default from the web panel: enforcement needs a deliberate root start from the terminal.
    _sniffer["proc"] = subprocess.Popen([sys.executable, os.path.join(HERE, "packet_sniffer.py"), "--dry-run"], cwd=os.getcwd())
    return jsonify(running=True, note="started in dry-run mode (logging only)")


@app.route("/sniffer/stop", methods=["POST"])
def sniffer_stop():
    p = _sniffer["proc"]
    if p and p.poll() is None:
        p.terminate()
    return jsonify(running=False)


@app.route("/logs")
def logs():
    return jsonify(_tail(LOG_FILE, 25))


@app.route("/simulate/<kind>", methods=["POST"])
def simulate(kind):
    """Run synthetic traffic through the real pipeline (flow table -> AI -> policy), logging only."""
    if kind not in ("benign", "attack"):
        abort(404)
    import synthetic_traffic as S
    from packet_sniffer import Sensor
    from response_policy import ResponsePolicy
    if "fw" not in _sim_firewall:
        from deploy_firewall import DeployedAIFirewall
        _sim_firewall["fw"] = DeployedAIFirewall()
    victim = "192.168.1.10"
    pk = S.benign_browsing(seconds=30) if kind == "benign" else (
        S.syn_flood(0, victim) + S.port_scan(5, victim) + S.ping_flood(10, victim))
    sensor = Sensor(_sim_firewall["fw"], ResponsePolicy(enforce=False), LOG_FILE, None, verbose=False)
    for p in S.sort_packets(pk):
        sensor.feed(p)
    sensor.tick(final=True)
    return jsonify(kind=kind, flows_scored=sum(sensor.counts.values()), decisions=sensor.counts)


if __name__ == "__main__":
    print(f"API token: {TOKEN}\nOpen http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000)
