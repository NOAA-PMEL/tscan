package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

type Config struct {
	MQTTBroker        string
	MQTTPort          int
	MQTTClientID      string
	MQTTSharedGroup   string
	InputTopics       []string
	OutputTopic       string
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
		MQTTClientID:      getEnv("TSCAN_MQTT_CLIENT_ID", fmt.Sprintf("tscan-%d", os.Getpid())),
		MQTTSharedGroup:   getEnv("TSCAN_MQTT_SHARED_GROUP", "tscan"),
		InputTopics:       topics,
		OutputTopic:       getEnv("TSCAN_MQTT_OUTPUT_TOPIC", "tscan/out"),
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

type scanJob struct {
	topic   string
	payload []byte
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

	opts := mqtt.NewClientOptions().
		AddBroker(fmt.Sprintf("tcp://%s:%d", cfg.MQTTBroker, cfg.MQTTPort)).
		SetClientID(cfg.MQTTClientID).
		SetAutoReconnect(true).
		SetConnectRetry(true).
		SetConnectRetryInterval(5 * time.Second).
		SetOrderMatters(false)

	opts.OnConnect = func(c mqtt.Client) {
		filters := make(map[string]byte, len(cfg.InputTopics))
		for _, t := range cfg.InputTopics {
			filters[formatSubTopic(cfg.MQTTSharedGroup, t)] = cfg.InputQoS
		}
		tok := c.SubscribeMultiple(filters, func(_ mqtt.Client, msg mqtt.Message) {
			rawCopy := make([]byte, len(msg.Payload()))
			copy(rawCopy, msg.Payload())

			select {
			case jobs <- scanJob{topic: msg.Topic(), payload: rawCopy}:
			case <-ctx.Done():
			}
		})
		if tok.Wait() && tok.Error() != nil {
			log.Printf("MQTT subscribe error: %v", tok.Error())
		} else {
			log.Printf("Subscribed to topics: %v (shared_group=%q, backend=%s)", cfg.InputTopics, cfg.MQTTSharedGroup, cfg.ScannerBackend)
		}
	}

	opts.OnConnectionLost = func(_ mqtt.Client, err error) {
		log.Printf("MQTT connection lost: %v", err)
	}

	client := mqtt.NewClient(opts)
	if tok := client.Connect(); tok.Wait() && tok.Error() != nil {
		log.Fatalf("Initial MQTT connect failed: %v", tok.Error())
	}
	defer client.Disconnect(250)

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

					scanCtx, scanCancel := context.WithTimeout(ctx, cfg.ScanTimeout)
					res, err := scanner.ScanBytes(scanCtx, job.payload)
					scanCancel()

					if err != nil {
						log.Printf("worker=%d action=drop reason=scan_error input_topic=%s bytes=%d detail=%q err=%v",
							workerID, job.topic, len(job.payload), res.Detail, err)
						continue
					}

					switch res.Verdict {
					case VerdictInfected:
						log.Printf("worker=%d action=drop reason=malware_detected input_topic=%s bytes=%d detail=%q",
							workerID, job.topic, len(job.payload), res.Detail)
						continue
					case VerdictClean:
						pubTok := client.Publish(cfg.OutputTopic, cfg.OutputQoS, false, job.payload)
						if pubTok.Wait() && pubTok.Error() != nil {
							log.Printf("worker=%d action=drop reason=publish_error input_topic=%s output_topic=%s err=%v",
								workerID, job.topic, cfg.OutputTopic, pubTok.Error())
						}
					default:
						log.Printf("worker=%d action=drop reason=unexpected_verdict input_topic=%s bytes=%d verdict=%q detail=%q",
							workerID, job.topic, len(job.payload), res.Verdict, res.Detail)
					}
				}
			}
		}(i)
	}

	<-ctx.Done()
	close(jobs)
	wg.Wait()
	log.Println("tscan shutdown complete.")
}