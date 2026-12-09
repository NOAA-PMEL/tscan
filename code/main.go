package main

import (
	"context"
	"fmt"
	"log"
	mathrand "math/rand"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/paho"
	"github.com/oklog/ulid/v2"
)

type Config struct {
	MQTTBroker        string
	MQTTPort          int
	MQTTClientID      string
	MQTTSharedGroup   string
	InputTopics       []string
	OutputTopic       string
	StripPrefix       string
	LogOnly           bool
	InputQoS          byte
	OutputQoS         byte
	ScannerBackend    string
	ClamdAddr         string
	ScanTimeout       time.Duration
	MaxChunkBytes     int
	WorkerConcurrency int
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

func generateULID() string {
	t := time.Now().UTC()
	entropy := ulid.Monotonic(mathrand.New(mathrand.NewSource(t.UnixNano())), 0)
	return ulid.MustNew(ulid.Timestamp(t), entropy).String()
}

func loadConfig() Config {
	rawTopics := getEnv("TSCAN_MQTT_INPUT_TOPICS", "tscan/in/#")
	var topics []string
	for _, t := range strings.Split(rawTopics, ",") {
		trimmed := strings.TrimSpace(t)
		if trimmed != "" {
			topics = append(topics, trimmed)
		}
	}

	return Config{
		MQTTBroker:        getEnv("TSCAN_MQTT_BROKER", "mqtt.default.svc.cluster.local"),
		MQTTPort:          getEnvInt("TSCAN_MQTT_PORT", 1883),
		MQTTClientID:      getEnv("TSCAN_MQTT_CLIENT_ID", fmt.Sprintf("tscan-%s", generateULID())),
		MQTTSharedGroup:   getEnv("TSCAN_MQTT_SHARED_GROUP", "tscan"),
		InputTopics:       topics,
		OutputTopic:       getEnv("TSCAN_MQTT_OUTPUT_TOPIC", "tscan/out"),
		StripPrefix:       getEnv("TSCAN_MQTT_STRIP_PREFIX", ""),
		LogOnly:           getEnvBool("TSCAN_LOG_ONLY", false),
		InputQoS:          byte(getEnvInt("TSCAN_MQTT_INPUT_QOS", 1)),
		OutputQoS:         byte(getEnvInt("TSCAN_MQTT_OUTPUT_QOS", 1)),
		ScannerBackend:    getEnv("TSCAN_BACKEND", "clamd"),
		ClamdAddr:         getEnv("TSCAN_CLAMD_ADDR", "clamd:3310"),
		ScanTimeout:       time.Duration(getEnvInt("TSCAN_CLAMD_TIMEOUT_MS", 5000)) * time.Millisecond,
		MaxChunkBytes:     getEnvInt("TSCAN_CLAMD_CHUNK_BYTES", 64*1024),
		WorkerConcurrency: getEnvInt("TSCAN_WORKERS", 16),
	}
}

func buildScanner(cfg Config) (Scanner, error) {
	switch cfg.ScannerBackend {
	case "clamd":
		return NewClamdScanner(cfg.ClamdAddr, cfg.ScanTimeout, cfg.MaxChunkBytes), nil
	default:
		return nil, fmt.Errorf("unsupported scanner backend: %q", cfg.ScannerBackend)
	}
}

func formatSubTopic(group, topic string) string {
	if group == "" {
		return topic
	}
	return fmt.Sprintf("$share/%s/%s", group, topic)
}

func resolveOutputTopic(inputTopic, stripPrefix, fallback string) string {
	if stripPrefix != "" && strings.HasPrefix(inputTopic, stripPrefix) {
		stripped := strings.TrimPrefix(strings.TrimPrefix(inputTopic, stripPrefix), "/")
		if stripped != "" {
			return stripped
		}
	}
	return fallback
}

func clonePublishProperties(props *paho.PublishProperties) *paho.PublishProperties {
	if props == nil {
		return nil
	}
	cp := *props
	if len(props.CorrelationData) > 0 {
		cp.CorrelationData = make([]byte, len(props.CorrelationData))
		copy(cp.CorrelationData, props.CorrelationData)
	}
	if len(props.User) > 0 {
		cp.User = make([]paho.UserProperty, len(props.User))
		copy(cp.User, props.User)
	}
	if len(props.SubscriptionIdentifier) > 0 {
		// SubscriptionIdentifier is broker-to-client only; omit when publishing.
		cp.SubscriptionIdentifier = nil
	}
	// TopicAlias is connection-scoped; clear when re-publishing to outTopic.
	cp.TopicAlias = nil
	return &cp
}

type scanJob struct {
	topic      string
	payload    []byte
	properties *paho.PublishProperties
}

func main() {
	cfg := loadConfig()
	if len(cfg.InputTopics) == 0 {
		log.Fatal("TSCAN_MQTT_INPUT_TOPICS must contain at least one topic")
	}

	scanner, err := buildScanner(cfg)
	if err != nil {
		log.Fatalf("Scanner initialization failed: %v", err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	jobs := make(chan scanJob, cfg.WorkerConcurrency*4)

	brokerURL, err := url.Parse(fmt.Sprintf("tcp://%s:%d", cfg.MQTTBroker, cfg.MQTTPort))
	if err != nil {
		log.Fatalf("Invalid broker URL: %v", err)
	}

	cliCfg := autopaho.ClientConfig{
		BrokerUrls:                    []*url.URL{brokerURL},
		KeepAlive:                     30,
		CleanStartOnInitialConnection: true,
		ConnectRetryDelay:             5 * time.Second,
		OnConnectionUp: func(cm *autopaho.ConnectionManager, _ *paho.Connack) {
			subs := make([]paho.SubscribeOptions, 0, len(cfg.InputTopics))
			for _, t := range cfg.InputTopics {
				subs = append(subs, paho.SubscribeOptions{
					Topic: formatSubTopic(cfg.MQTTSharedGroup, t),
					QoS:   cfg.InputQoS,
				})
			}

			subCtx, subCancel := context.WithTimeout(ctx, 10*time.Second)
			defer subCancel()

			if _, err := cm.Subscribe(subCtx, &paho.Subscribe{Subscriptions: subs}); err != nil {
				log.Printf("MQTT subscribe error: %v", err)
			} else {
				log.Printf("Subscribed to topics: %v (shared_group=%q, backend=%s, strip_prefix=%q, log_only=%t)",
					cfg.InputTopics, cfg.MQTTSharedGroup, cfg.ScannerBackend, cfg.StripPrefix, cfg.LogOnly)
			}
		},
		OnConnectError: func(err error) {
			log.Printf("MQTT connect error: %v", err)
		},
		ClientConfig: paho.ClientConfig{
			ClientID: cfg.MQTTClientID,
			OnPublishReceived: []func(paho.PublishReceived) (bool, error){
				func(pr paho.PublishReceived) (bool, error) {
					rawCopy := make([]byte, len(pr.Packet.Payload))
					copy(rawCopy, pr.Packet.Payload)
					propsCopy := clonePublishProperties(pr.Packet.Properties)

					select {
					case jobs <- scanJob{
						topic:      pr.Packet.Topic,
						payload:    rawCopy,
						properties: propsCopy,
					}:
					case <-ctx.Done():
					}
					return true, nil
				},
			},
			OnClientError: func(err error) {
				log.Printf("MQTT connection lost: %v", err)
			},
		},
	}

	cm, err := autopaho.NewConnection(ctx, cliCfg)
	if err != nil {
		log.Fatalf("Initial MQTT connect failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < cfg.WorkerConcurrency; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job, ok := <-jobs:
					if !ok {
						return
					}

					outTopic := resolveOutputTopic(job.topic, cfg.StripPrefix, cfg.OutputTopic)

					scanCtx, scanCancel := context.WithTimeout(ctx, cfg.ScanTimeout)
					res, err := scanner.ScanBytes(scanCtx, job.payload)
					scanCancel()

					shouldPublish := false
					if err != nil {
						action := "drop"
						if cfg.LogOnly {
							action = "passthrough"
							shouldPublish = true
						}
						log.Printf("worker=%d action=%s reason=scan_error input_topic=%s output_topic=%s bytes=%d detail=%q err=%v",
							workerID, action, job.topic, outTopic, len(job.payload), res.Detail, err)
					} else {
						switch res.Verdict {
						case VerdictInfected:
							action := "drop"
							if cfg.LogOnly {
								action = "passthrough"
								shouldPublish = true
							}
							log.Printf("worker=%d action=%s reason=malware_detected input_topic=%s output_topic=%s bytes=%d detail=%q",
								workerID, action, job.topic, outTopic, len(job.payload), res.Detail)
						case VerdictClean:
							if cfg.LogOnly {
								log.Printf("worker=%d action=passthrough reason=clean input_topic=%s output_topic=%s bytes=%d",
									workerID, job.topic, outTopic, len(job.payload))
							}
							shouldPublish = true
						default:
							action := "drop"
							if cfg.LogOnly {
								action = "passthrough"
								shouldPublish = true
							}
							log.Printf("worker=%d action=%s reason=unexpected_verdict input_topic=%s output_topic=%s bytes=%d verdict=%q detail=%q",
								workerID, action, job.topic, outTopic, len(job.payload), res.Verdict, res.Detail)
						}
					}

					if shouldPublish {
						pubCtx, pubCancel := context.WithTimeout(ctx, 5*time.Second)
						_, pubErr := cm.Publish(pubCtx, &paho.Publish{
							Topic:      outTopic,
							QoS:        cfg.OutputQoS,
							Retain:     false,
							Payload:    job.payload,
							Properties: job.properties,
						})
						pubCancel()
						if pubErr != nil {
							log.Printf("worker=%d action=drop reason=publish_error input_topic=%s output_topic=%s err=%v",
								workerID, job.topic, outTopic, pubErr)
						}
					}
				}
			}
		}(i)
	}

	<-ctx.Done()
	close(jobs)
	wg.Wait()
	discCtx, discCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	_ = cm.Disconnect(discCtx)
	discCancel()
	log.Println("tscan shutdown complete.")
}