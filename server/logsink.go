package main

import (
	"io"
	"os"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// logSink is where the serving process's log lines go: its own rotating file
// (data/logs/server.log), and stderr beside it, which a systemd unit sends to
// the journal. A Synology package sends stderr to a plain file that only a
// package start rotates, so on that channel the rotating file is the only
// destination, and stderr carries only what the Go runtime writes there
// itself, a panic's trace.
func logSink(channel string, logs io.Writer) io.Writer {
	if channel == "synology" {
		return logs
	}
	return io.MultiWriter(os.Stderr, logs)
}

// certLogger is CertMagic's logger over the same sink, so certificate and
// ACME events land in server.log beside everything else; its own default
// writes to stderr alone.
func certLogger(w io.Writer) *zap.Logger {
	return zap.New(zapcore.NewCore(
		zapcore.NewConsoleEncoder(zap.NewProductionEncoderConfig()),
		zapcore.AddSync(w),
		zap.InfoLevel,
	))
}
