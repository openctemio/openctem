package jobs

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	"github.com/hibiken/asynq"

	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// WorkerConfig holds the configuration for the job worker.
type WorkerConfig struct {
	RedisAddr     string
	RedisPassword string
	RedisDB       int
	// RedisTLS is nil for a plaintext Redis (redis.TLSConfig).
	RedisTLS    *tls.Config
	Concurrency int
	// AIConcurrency is the size of the pool that runs AI triage only. It is not
	// what protects the model (llm.PlaceStore does): a run without a place ends
	// at once.
	AIConcurrency int
}

// WorkerOption is a functional option for configuring the Worker.
type WorkerOption func(*Worker)

// Worker processes background jobs.
type Worker struct {
	server *asynq.Server
	// ai runs AI triage in a pool of its own: a slow model never keeps anything
	// else waiting.
	ai                *asynq.Server
	mux               *asynq.ServeMux
	logger            *logger.Logger
	aiTriageProcessor AITriageProcessor
}

// WithAITriageProcessor adds an AI triage processor to the worker.
func WithAITriageProcessor(processor AITriageProcessor) WorkerOption {
	return func(w *Worker) {
		w.aiTriageProcessor = processor
	}
}

// NewWorker creates a new background job worker.
func NewWorker(cfg WorkerConfig, emailService *auth.EmailService, log *logger.Logger, opts ...WorkerOption) (*Worker, error) {
	opt := asynq.RedisClientOpt{
		Addr:      cfg.RedisAddr,
		Password:  cfg.RedisPassword,
		DB:        cfg.RedisDB,
		TLSConfig: cfg.RedisTLS,
	}
	server := asynq.NewServer(
		opt,
		asynq.Config{
			Concurrency: cfg.Concurrency,
			Queues: map[string]int{
				"default": 10,
				"email":   5,
			},
		},
	)
	ai := asynq.NewServer(opt, asynq.Config{
		Concurrency:    cfg.AIConcurrency,
		Queues:         map[string]int{aiTriageQueue: 1},
		RetryDelayFunc: aiTriageRetryDelay,
		// A free place is not left empty until the default of 5 seconds.
		DelayedTaskCheckInterval: time.Second,
		// Waiting for a place is no failure and uses up no attempt.
		IsFailure: func(err error) bool { return err != nil && !waits(err) },
		// asynq's own line for every waiting attempt says nothing.
		LogLevel: asynq.FatalLevel,
	})

	mux := asynq.NewServeMux()

	// Email handlers are the only ones that need a configured SMTP sender, so
	// they are registered conditionally. The worker itself must be built (and
	// started) even without one: AI-triage, Jira sync and GitHub sync tasks are
	// enqueued regardless of SMTP, and with no worker running they would pile
	// up in Redis with nothing consuming them.
	if emailService != nil {
		emailHandler := NewEmailTaskHandler(emailService, log)
		mux.HandleFunc(TypeEmailWelcome, emailHandler.HandleWelcomeEmail)
		mux.HandleFunc(TypeEmailVerification, emailHandler.HandleVerificationEmail)
		mux.HandleFunc(TypeEmailPasswordReset, emailHandler.HandlePasswordReset)
		log.Info("email task handlers registered")
	} else {
		log.Warn("email task handlers NOT registered - SMTP is not configured; "+
			"other job handlers still run",
			"unregistered_task_types", strings.Join([]string{
				TypeEmailWelcome,
				TypeEmailVerification,
				TypeEmailPasswordReset,
			}, ","),
		)
	}

	w := &Worker{
		server: server,
		ai:     ai,
		mux:    mux,
		logger: log,
	}

	// Apply options
	for _, opt := range opts {
		opt(w)
	}

	// Register AI triage handlers if processor is provided
	if w.aiTriageProcessor != nil {
		aiTriageHandler := NewAITriageTaskHandler(w.aiTriageProcessor, log.Logger)
		aiTriageHandler.RegisterHandlers(mux)
		log.Info("AI triage task handlers registered")
	}

	return w, nil
}

// Start starts the worker.
func (w *Worker) Start() error {
	w.logger.Info("starting job worker")
	return w.start()
}

// start starts both pools.
func (w *Worker) start() error {
	if err := w.server.Start(w.mux); err != nil {
		return err
	}
	if err := w.ai.Start(w.mux); err != nil {
		w.server.Shutdown()
		return err
	}
	return nil
}

// Stop stops the worker gracefully.
func (w *Worker) Stop() {
	w.logger.Info("stopping job worker")
	w.ai.Shutdown()
	w.server.Shutdown()
}

// Shutdown is an alias for Stop for compatibility.
func (w *Worker) Shutdown() {
	w.Stop()
}

// Run runs the worker until shutdown.
func (w *Worker) Run(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		errCh <- w.start()
	}()

	select {
	case <-ctx.Done():
		w.Stop()
		return ctx.Err()
	case err := <-errCh:
		if err != nil {
			return fmt.Errorf("worker error: %w", err)
		}
		return nil
	}
}
