# tscan (`telemetry-scan`)

Standalone Go payload and telemetry scanning service for `envds` and GitOps/ArgoCD deployments. It subscribes to configurable MQTT topics, streams raw payload bytes to a pluggable scanner backend (`clamd` over `INSTREAM` by default), re-publishes untouched clean payloads to a configurable output topic, and logs and drops detections or scan errors.

## Repository Layout

```text
tscan/
├── go.mod
├── main.go
├── scanner.go
├── clamd.go
├── README.md
└── docker/
    └── clamav/
        ├── clamd.conf
        └── freshclam.conf
```
---

### Legal Disclaimer

*This repository is a software product and is not official communication of the National Oceanic and Atmospheric Administration (NOAA), or the United States Department of Commerce (DOC). All NOAA GitHub project code is provided on an 'as is' basis and the user assumes responsibility for its use. Any claims against the DOC or DOC bureaus stemming from the use of this GitHub project will be governed by all applicable Federal law. Any reference to specific commercial products, processes, or services by service mark, trademark, manufacturer, or otherwise, does not constitute or imply their endorsement, recommendation, or favoring by the DOC. The DOC seal and logo, or the seal and logo of a DOC bureau, shall not be used in any manner to imply endorsement of any commercial product or activity by the DOC or the United States Government.*
