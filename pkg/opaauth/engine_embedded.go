package opaauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/storage/inmem"
	"go.uber.org/zap"
	"go.yaml.in/yaml/v3"
)

type preparedSnapshot struct {
	prepared    rego.PreparedEvalQuery
	fingerprint string
	epoch       uint64
}

// EmbeddedEngine compiles Rego policies in-process using OPA Go SDK v1
// and supports lock-free reads with atomic hot reload + last-known-good rollback.
type EmbeddedEngine struct {
	policyPath     string
	dataPath       string
	query          string
	reloadInterval time.Duration
	logger         *zap.Logger
	metrics        *Metrics

	snapshot atomic.Pointer[preparedSnapshot]
	epochSeq atomic.Uint64
	stopCh   chan struct{}
	doneCh   chan struct{}
}

func NewEmbeddedEngine(cfg *Config, logger *zap.Logger, metrics *Metrics) (*EmbeddedEngine, error) {
	e := &EmbeddedEngine{
		policyPath:     cfg.PolicyPath,
		dataPath:       cfg.DataPath,
		query:          cfg.Query,
		reloadInterval: cfg.reloadInterval,
		logger:         logger,
		metrics:        metrics,
		stopCh:         make(chan struct{}),
		doneCh:         make(chan struct{}),
	}
	if err := e.reload(context.Background(), true); err != nil {
		return nil, err
	}
	if e.reloadInterval > 0 {
		go e.watchLoop()
	} else {
		close(e.doneCh)
	}
	return e, nil
}

func (e *EmbeddedEngine) PolicyEpoch() uint64 {
	if s := e.snapshot.Load(); s != nil {
		return s.epoch
	}
	return 0
}

func (e *EmbeddedEngine) Evaluate(ctx context.Context, input *PolicyInput) (*Decision, error) {
	snap := e.snapshot.Load()
	if snap == nil {
		return nil, errors.New("opa embedded policy not initialized")
	}
	rs, err := snap.prepared.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return nil, fmt.Errorf("opa eval failed: %w", err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, errors.New("opa query returned undefined/empty result")
	}
	return decodeDecision(rs[0].Expressions[0].Value)
}

func (e *EmbeddedEngine) ForceReload(ctx context.Context) error {
	return e.reload(ctx, true)
}

func (e *EmbeddedEngine) watchLoop() {
	defer close(e.doneCh)
	ticker := time.NewTicker(e.reloadInterval)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			if err := e.reload(context.Background(), false); err != nil {
				if e.logger != nil {
					e.logger.Error("opa policy hot reload failed; keeping last-known-good snapshot", zap.Error(err))
				}
				if e.metrics != nil {
					e.metrics.recordReload(context.Background(), "error")
				}
			}
		}
	}
}

func (e *EmbeddedEngine) reload(ctx context.Context, force bool) error {
	modules, dataMap, fp, err := loadPolicyBundle(e.policyPath, e.dataPath)
	if err != nil {
		return err
	}
	if cur := e.snapshot.Load(); !force && cur != nil && cur.fingerprint == fp {
		return nil
	}

	opts := []func(*rego.Rego){
		rego.Query(e.query),
		rego.Strict(false),
	}
	if dataMap != nil {
		opts = append(opts, rego.Store(inmem.NewFromObject(dataMap)))
	}
	names := make([]string, 0, len(modules))
	for name := range modules {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		opts = append(opts, rego.Module(name, modules[name]))
	}

	pq, err := rego.New(opts...).PrepareForEval(ctx)
	if err != nil {
		return fmt.Errorf("failed to compile rego policy: %w", err)
	}

	newEpoch := e.epochSeq.Add(1)
	e.snapshot.Store(&preparedSnapshot{
		prepared:    pq,
		fingerprint: fp,
		epoch:       newEpoch,
	})
	if e.metrics != nil {
		e.metrics.recordReload(ctx, "ok")
	}
	if e.logger != nil {
		e.logger.Info("opa embedded policy loaded",
			zap.Uint64("epoch", newEpoch),
			zap.Int("module_count", len(modules)),
			zap.String("fingerprint", fp[:12]),
		)
	}
	return nil
}

func (e *EmbeddedEngine) Close() error {
	select {
	case <-e.stopCh:
	default:
		close(e.stopCh)
	}
	<-e.doneCh
	return nil
}

func loadPolicyBundle(policyPath, dataPath string) (map[string]string, map[string]any, string, error) {
	info, err := os.Stat(policyPath)
	if err != nil {
		return nil, nil, "", fmt.Errorf("stat policy_path %q: %w", policyPath, err)
	}
	modules := make(map[string]string)
	h := sha256.New()

	if info.IsDir() {
		err = filepath.WalkDir(policyPath, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			name := filepath.Base(path)
			if !strings.HasSuffix(name, ".rego") || strings.HasSuffix(name, "_test.rego") {
				return nil
			}
			b, rErr := os.ReadFile(path)
			if rErr != nil {
				return rErr
			}
			rel, _ := filepath.Rel(policyPath, path)
			modules[rel] = string(b)
			return nil
		})
		if err != nil {
			return nil, nil, "", fmt.Errorf("walk policy_path: %w", err)
		}
	} else {
		b, rErr := os.ReadFile(policyPath)
		if rErr != nil {
			return nil, nil, "", rErr
		}
		modules[filepath.Base(policyPath)] = string(b)
	}
	if len(modules) == 0 {
		return nil, nil, "", fmt.Errorf("no .rego policy files found at %q", policyPath)
	}

	keys := make([]string, 0, len(modules))
	for k := range modules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(modules[k]))
		h.Write([]byte{0})
	}

	var dataMap map[string]any
	if dataPath != "" {
		b, rErr := os.ReadFile(dataPath)
		if rErr != nil {
			return nil, nil, "", fmt.Errorf("read data_path %q: %w", dataPath, rErr)
		}
		if strings.HasSuffix(strings.ToLower(dataPath), ".yaml") || strings.HasSuffix(strings.ToLower(dataPath), ".yml") {
			if err := yaml.Unmarshal(b, &dataMap); err != nil {
				return nil, nil, "", fmt.Errorf("parse yaml data_path: %w", err)
			}
		} else {
			if err := json.Unmarshal(b, &dataMap); err != nil {
				return nil, nil, "", fmt.Errorf("parse json data_path: %w", err)
			}
		}
		h.Write([]byte("DATA"))
		h.Write(b)
	}
	return modules, dataMap, hex.EncodeToString(h.Sum(nil)), nil
}

func decodeDecision(raw any) (*Decision, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("marshal opa decision: %w", err)
	}
	var d Decision
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("unmarshal opa decision: %w", err)
	}
	if d.HTTPStatus == 0 {
		if d.Allow {
			d.HTTPStatus = 200
		} else {
			d.HTTPStatus = 403
		}
	}
	return &d, nil
}
