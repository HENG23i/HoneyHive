# HoneyHive FYP project

HoneyHive records interactions with three Docker-based decoys, normalises evidence into SQLite, and presents events and sessions in an authenticated Flask dashboard. The package includes the application source exported from the submission VM, fresh installation scripts, and the synthetic Web and MariaDB decoy data. The installer creates new accounts and empty monitoring storage on the examiner’s VM.

## Prepare a fresh Ubuntu VM

Use an Ubuntu VM with an ordinary user account, `sudo`, systemd, and Internet access for the initial dependency and container downloads. HoneyHive was developed on Ubuntu 22.04.5 LTS with 2 vCPUs, about 3.8 GiB RAM, and a 30 GiB disk. Use Python 3.10 or later with `python3-venv`, and install the Docker Engine and Compose v2 plugin. [Docker installation guide for Ubuntu](https://docs.docker.com/engine/install/ubuntu/)

```bash
sudo apt update
sudo apt install python3 python3-venv unzip curl mariadb-client openssh-client
sudo systemctl enable --now docker
```

## Install HoneyHive

Extract the `HoneyHive` directory directly under your Ubuntu home directory. Use a fresh VM for the procedure so the service names and local ports are available.

```bash
unzip HoneyHive_FYP_Project_Submission.zip -d "$HOME"
cd "$HOME/HoneyHive"
python3 -B tools/verify_package.py .
bash install.sh --check
bash install.sh --apply
```

Create a unique dashboard administrator password at the setup prompt. Open `http://127.0.0.1:5000/` in the Ubuntu browser and sign in. The initial event count is zero. The three decoy listeners are bound to the Ubuntu VM’s loopback interface.

| Service | Ubuntu address or port | Decoy account |
| --- | --- | --- |
| Cowrie SSH | `127.0.0.1:2222` | `root` inside Cowrie’s emulated shell |
| Web case portal | `http://127.0.0.1:8081/` | `portal_reader` |
| MariaDB decoy | `127.0.0.1:3306` | `reader` on the `operations` schema |

## Verify capture and display

Run these checks in the same VM. Setup generates the decoy passwords in `~/HoneyHive/.functional-decoys/`. Read them in your own terminal when needed.

1. For Cowrie, read `~/HoneyHive/.functional-decoys/ssh-password` locally, connect with `ssh -p 2222 root@127.0.0.1`, and try `whoami` and `exit` in the emulated shell.
2. For the Web decoy, sign in at `http://127.0.0.1:8081/` with `portal_reader` and the value in `~/HoneyHive/.functional-decoys/web-password`. Open a synthetic case and sign out.
3. For MariaDB, use the value in `~/HoneyHive/.functional-decoys/database-password` at the prompt. Run `mariadb --protocol=TCP -h 127.0.0.1 -P 3306 -u reader -p operations` and read the synthetic `equipment` table using `SELECT asset_id FROM equipment LIMIT 3;`.
4. In the authenticated dashboard, open **Honeypot services → Service evidence**. Allow the collectors to poll their journals, then refresh and check the corresponding SSH, Web Login and Database timelines. An audited Database event should identify the table read.

For a status check, use:

```bash
systemctl is-active honeyhive-dashboard.service \
  honeyhive-monitor@sqlite_log_monitor.py.service \
  honeyhive-monitor@web_log_monitor.py.service \
  honeyhive-monitor@database_log_monitor.py.service
bash decoys/start.sh status
```

If the Docker socket requires `sudo`, run `sudo -v` in that terminal before the decoy status or stop command.

If a collector is inactive, check its journal with `journalctl -u` and the exact unit name. Treat the SQLite evidence store and the journal directories as private. For **Local operational health**, the freshly generated token is in `~/HoneyHive/.dashboard-admin/operations-token`. Docker container telemetry requires that the dashboard service user already have permission to inspect the local Docker daemon. You can verify container status separately with the command above.

## Enable model-assisted analysis

Install Ollama if needed and start its local service. Pull the model used by this HoneyHive release. [Ollama Linux setup](https://docs.ollama.com/linux)

```bash
sudo systemctl enable --now ollama
ollama pull llama3.2:1b
ollama list
```

In the dashboard, run **Overall Analysis**. Then select one of the recorded sessions in **Ask HoneyHive** and ask it to explain the session with evidence. Check the response mode and open a citation. If model inference is unavailable, use the labelled evidence-based fallback.

## Enable IP geolocation if needed

Place an authorised copy of the GeoLite2 City database at `~/HoneyHive/data/geoip/GeoLite2-City.mmdb` and restart the dashboard service. Location estimates depend on the recorded public address. Loopback and private network addresses remain available in event evidence. [MaxMind GeoLite databases](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/)

## Stop the deployment

```bash
sudo systemctl stop honeyhive-dashboard.service \
  honeyhive-monitor@sqlite_log_monitor.py.service \
  honeyhive-monitor@web_log_monitor.py.service \
  honeyhive-monitor@database_log_monitor.py.service
bash decoys/start.sh stop
```

These commands leave local evidence and the decoy volumes available for the next start. To resume, run `bash decoys/start.sh` and start the same four systemd units. Installation and verification cover a local teaching lab. Reported Chapter 5 measurements are associated with the original test runs cited in the report.
