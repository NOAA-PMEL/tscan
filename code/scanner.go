package main

import "context"

type Verdict string

const (
	VerdictClean    Verdict = "clean"
	VerdictInfected Verdict = "infected"
	VerdictError    Verdict = "error"
)

type ScanResult struct {
	Verdict Verdict
	Detail  string
}

type Scanner interface {
	ScanBytes(ctx context.Context, data []byte) (ScanResult, error)
}