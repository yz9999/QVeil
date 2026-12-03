//go:build windows

package main

import (
	"os"
	"os/signal"
)

func notifyServerSignals(sigCh chan<- os.Signal) {
	signal.Notify(sigCh, os.Interrupt)
}

func isReloadSignal(_ os.Signal) bool {
	return false
}
