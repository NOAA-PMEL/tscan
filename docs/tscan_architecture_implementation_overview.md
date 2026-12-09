# `tscan` (`telemetry-scan`) Architecture and Implementation Overview

## 1. Purpose and Context

`tscan` (`telemetry-scan`) is a standalone Go payload and telemetry scanning service designed for `envds` and multi-environment GitOps/ArgoCD deployments. It addresses malicious-code inspection (aligned with NIST SP 800-53 `SI-3` considerations within a NOAA FISMA boundary) while preserving payload byte immutability and avoiding per-object cloud scanning fees on high-frequency telemetry streams.

Key design goals established for the service:
* **Payload Immutability:** Incoming MQTT payload bytes are copied and passed directly to the scanner backend without parsing, flattening, or modifying underlying payload structures (such as CF-compliant / netCDF JSON structures). Clean payloads are re-published verbatim to a configurable output topic.
* **Backend Modularity:** Scanning is isolated behind a `Scanner` interface (`ScanBytes(ctx context.Context, data []byte) (ScanResult, error)`) so backends (starting with `clamd` over `zINSTREAM`) can be swapped or extended in the future without altering the MQTT transport layer.
* **Horizontal Worker Scaling with Bounded Daemon Memory:** For the initial proof of concept (PoC), `clamd` runs as a shared service (single replica in the base PoC manifest) to avoid multiplying multi-GB signature database memory footprints across every scanner replica, while stateless `tscan` workers scale horizontally behind MQTT shared subscriptions (`$share/<group>/<topic>`).
* **GitOps / ArgoCD Separation:** Application source code and ClamAV daemon/updater configurations reside in the `tscan` repository, while Kubernetes/Kustomize manifests for ArgoCD (and manual `kubectl` workflows) are maintained in a separate GitOps repository (`gitops-repo/apps/tscan/`).

---

## 2. Repository and Deployment Layout

### Application Repository (`tscan`)

```text
tscan/
├── go.mod
├── main.go
├── scanner.go
├── clamd.go
└── docker/
    └── clamav/
        ├── clamd.conf
        └── freshclam.conf
```

### GitOps Repository (`gitops-repo/apps/tscan/`)

```text
gitops-repo/
└── apps/
    └── tscan/
        ├── base/
        │   ├── kustomization.yaml
        │   ├── clamav-pvc.yaml
        │   ├── clamav-deployment.yaml
        │   ├── clamav-service.yaml
        │   ├── scanner-configmap.yaml
        │   └── scanner-deployment.yaml
        └── overlays/
            └── dev/
                └── kustomization.yaml
```

---

## 3. Core Components and Behavior

### Scanner Interface (`scanner.go`)

Defines backend-agnostic verdict types and the `Scanner` contract:
* Verdicts: `VerdictClean` (`"clean"`), `VerdictInfected` (`"infected"`), `VerdictError` (`"error"`).
* `ScanResult`: Holds `Verdict` and `Detail`.
* `Scanner`: Exposes `ScanBytes(ctx context.Context, data []byte) (ScanResult, error)`.

### ClamAV Backend (`clamd.go`)

Implements `ClamdScanner` using the `zINSTREAM` protocol over TCP:
* Dials `Addr` with `DialContext` and enforces a scan deadline derived from `ctx` and `Timeout`.
* Sends `zINSTREAM\x00`, streams payload bytes in chunks up to `MaxChunkSize` prefixed with a 4-byte big-endian uint32 length, terminates with a 4-byte zero chunk, and reads the response line.
* Maps `FOUND` suffix responses to `VerdictInfected`, `OK` suffix responses to `VerdictClean`, and unexpected responses or I/O/timeout errors to `VerdictError`.

### MQTT Transport and Worker Pool (`main.go`)

* **Subscription:** Connects to `TSCAN_MQTT_BROKER:TSCAN_MQTT_PORT` and subscribes to `TSCAN_MQTT_INPUT_TOPICS` (formatted as `$share/<TSCAN_MQTT_SHARED_GROUP>/<topic>` when `TSCAN_MQTT_SHARED_GROUP` is non-empty).
* **Buffering and Concurrency:** Copies incoming `msg.Payload()` bytes into a buffered `jobs` channel and dispatches across `TSCAN_WORKERS` worker goroutines.
* **Disposition:**
  * `VerdictClean`: Re-publishes exact `job.payload` bytes to `TSCAN_MQTT_OUTPUT_TOPIC` with `TSCAN_MQTT_OUTPUT_QOS`.
  * `VerdictInfected`, scan/timeout errors, unexpected verdicts, or publish errors: Logged and dropped (no re-publish).
* **HTTP API:** Deferred for a later iteration.

### ClamAV Daemon and Updater (`docker/clamav/`)

* `clamd.conf`: Listens on `TCPSocket 3310` (`TCPAddr 0.0.0.0`), uses `DatabaseDirectory /var/lib/clamav`, `LocalSocket /var/lib/clamav/clamd.sock`, `MaxThreads 8`, `ReadTimeout 120`, `StreamMaxLength 25M`, and `ConcurrentDatabaseReload no`.
* `freshclam.conf`: Configures signature updates from `database.clamav.net` (`Checks 12`), writes `/var/log/clamav/freshclam.log`, and notifies `/etc/clamav/clamd.conf`.

---

## 4. Configuration Reference

### Environment Variables (`main.go`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `TSCAN_MQTT_BROKER` | `mqtt.default.svc.cluster.local` | MQTT broker hostname |
| `TSCAN_MQTT_PORT` | `1883` | MQTT broker TCP port |
| `TSCAN_MQTT_CLIENT_ID` | `tscan-<pid>` | MQTT client identifier |
| `TSCAN_MQTT_SHARED_GROUP` | `tscan` | Shared subscription group (`$share/<group>/<topic>`); empty disables shared prefix |
| `TSCAN_MQTT_INPUT_TOPICS` | `tscan/in/#` | Comma-separated input MQTT topic filters |
| `TSCAN_MQTT_OUTPUT_TOPIC` | `tscan/out` | Output MQTT topic for clean payloads |
| `TSCAN_MQTT_INPUT_QOS` | `1` | Input subscription QoS |
| `TSCAN_MQTT_OUTPUT_QOS` | `1` | Output publish QoS |
| `TSCAN_BACKEND` | `clamd` | Scanner backend (`clamd`) |
| `TSCAN_CLAMD_ADDR` | `clamd:3310` | `clamd` TCP `host:port` |
| `TSCAN_CLAMD_TIMEOUT_MS` | `5000` | Per-scan timeout in milliseconds |
| `TSCAN_CLAMD_CHUNK_BYTES` | `65536` | `INSTREAM` chunk size in bytes |
| `TSCAN_WORKERS` | `16` | Number of worker goroutines per scanner pod |

### PoC Kubernetes Resource Baselines (`gitops-repo/apps/tscan/base/`)

* `tscan-clamav-pvc`: `2Gi` `ReadWriteOnce` PVC mounted at `/var/lib/clamav`.
* `tscan-clamav` `Deployment`: `replicas: 1`, `Recreate` strategy, image `clamav/clamav:1.4`, port `3310`, requests `250m` CPU / `2Gi` memory, limits `1500m` CPU / `3Gi` memory.
* `tscan-clamd` `Service`: Exposes TCP port `3310` (`instream`).
* `tscan` `Deployment`: `replicas: 2`, image `ghcr.io/your-org/tscan:latest`, requests `100m` CPU / `64Mi` memory, limits `500m` CPU / `256Mi` memory.
* `overlays/dev/kustomization.yaml`: Sets `namespace: pmel-dev-system` over `../../base`.

---

## 5. Open Items for Dev and IT Review

* **Signature Mirror / Network Policy:** Confirm how `freshclam` accesses signature updates within the cluster/FISMA network boundary (direct mirror, internal mirror, or proxy) and restrict port `3310` access to authorized pods.
* **Resource Sizing & HA:** Measure actual `clamd` RSS during startup and signature reloads in `dev` before deciding on multi-replica `clamd` HA or adjusting CPU/memory limits.
* **Quarantine / Alerting & HTTP API:** Determine whether hits/timeouts should remain log-and-drop or also emit dedicated operational/quarantine messages or files, and specify the HTTP API contract when ready.