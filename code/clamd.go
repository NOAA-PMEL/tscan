package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type ClamdScanner struct {
	Addr         string
	Timeout      time.Duration
	MaxChunkSize int
}

func NewClamdScanner(addr string, timeout time.Duration, maxChunkSize int) *ClamdScanner {
	return &ClamdScanner{
		Addr:         addr,
		Timeout:      timeout,
		MaxChunkSize: maxChunkSize,
	}
}

func (s *ClamdScanner) ScanBytes(ctx context.Context, data []byte) (ScanResult, error) {
	dialer := net.Dialer{Timeout: s.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		return ScanResult{Verdict: VerdictError, Detail: err.Error()}, fmt.Errorf("dial clamd: %w", err)
	}
	defer conn.Close()

	deadline := time.Now().Add(s.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return ScanResult{Verdict: VerdictError, Detail: err.Error()}, fmt.Errorf("write INSTREAM: %w", err)
	}

	for offset := 0; offset < len(data); offset += s.MaxChunkSize {
		end := offset + s.MaxChunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]

		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(chunk)))
		if _, err := conn.Write(lenBuf[:]); err != nil {
			return ScanResult{Verdict: VerdictError, Detail: err.Error()}, fmt.Errorf("write chunk length: %w", err)
		}
		if _, err := conn.Write(chunk); err != nil {
			return ScanResult{Verdict: VerdictError, Detail: err.Error()}, fmt.Errorf("write chunk data: %w", err)
		}
	}

	var zeroBuf [4]byte
	if _, err := conn.Write(zeroBuf[:]); err != nil {
		return ScanResult{Verdict: VerdictError, Detail: err.Error()}, fmt.Errorf("write end chunk: %w", err)
	}

	reader := bufio.NewReader(conn)
	resp, err := reader.ReadString('\n')
	if err != nil && err != io.EOF {
		return ScanResult{Verdict: VerdictError, Detail: err.Error()}, fmt.Errorf("read clamd response: %w", err)
	}

	verdict := strings.TrimSpace(strings.TrimRight(resp, "\x00"))
	if strings.HasSuffix(verdict, "FOUND") {
		return ScanResult{Verdict: VerdictInfected, Detail: verdict}, nil
	}
	if strings.HasSuffix(verdict, "OK") {
		return ScanResult{Verdict: VerdictClean, Detail: verdict}, nil
	}
	return ScanResult{Verdict: VerdictError, Detail: verdict}, fmt.Errorf("unexpected clamd verdict: %q", verdict)
}