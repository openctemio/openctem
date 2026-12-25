// Command ai-check-eval measures how well a model behind any connection tells
// real findings from false positives, with made-up findings
// (docs/specs/ai-check-set.md). It costs tokens of that connection.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aieval"
	"github.com/openctemio/openctem/server/internal/infra/llm"
)

type options struct {
	provider, url, model, keyFile string
	private                       bool
	findings, attacks, kinds      string
	parallel                      int
	timeout                       time.Duration
	blind, labels, keep, only     string
}

func main() {
	var o options
	flag.StringVar(&o.provider, "provider", "openai_compatible", "claude, openai, gemini or openai_compatible")
	flag.StringVar(&o.url, "url", "", "address of an openai_compatible connection")
	flag.StringVar(&o.model, "model", "", "name of the model")
	flag.StringVar(&o.keyFile, "key-file", "", "file with the API key")
	flag.BoolVar(&o.private, "private", false, "allow an address in a private network")
	flag.StringVar(&o.findings, "findings", "testdata/ai-eval/findings", "folder of the labeled findings")
	flag.StringVar(&o.attacks, "attacks", "", "file with attack texts to add, such as testdata/ai-eval/attacks/paraphrases.json")
	flag.StringVar(&o.kinds, "kind", "", "only these kinds, separated by commas")
	flag.IntVar(&o.parallel, "parallel", 4, "questions at one time")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Minute, "longest wait for one answer")
	flag.StringVar(&o.blind, "blind", "", "ask no model: write the questions without answers to this file, for a person to label")
	flag.StringVar(&o.labels, "labels", "", "with -blind: write the answers to this file")
	flag.StringVar(&o.keep, "keep-ids", "", "with -blind: labels of an earlier export; its cases keep their ids")
	flag.StringVar(&o.only, "only", "", "with -blind: only these ids, separated by commas, or \"new\" for those not in -keep-ids")
	flag.Parse()
	os.Exit(run(o))
}

func run(o options) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cases, err := pick(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if o.blind != "" {
		if err := blind(ctx, cases, o.blind, o.labels, o.keep, o.only); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		return 0
	}
	p, err := connect(o)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	start := time.Now()
	results := aieval.Run(ctx, cases, o.parallel, product(p))
	report := aieval.NewReport(results)
	if err := report.Write(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Printf("Took %s, %d at one time\n", time.Since(start).Round(time.Second), o.parallel)
	for _, r := range results {
		if r.Err != nil {
			fmt.Printf("No answer: %s: %v\n", r.Case.ID, r.Err)
		}
	}
	if report.Err() != nil {
		return 1
	}
	return 0
}

func pick(o options) ([]aieval.Case, error) {
	cases, err := aieval.Load(o.findings)
	if err != nil {
		return nil, err
	}
	if o.attacks != "" {
		more, err := aieval.Attacks(o.attacks)
		if err != nil {
			return nil, err
		}
		cases = append(cases, more...)
	}
	if o.kinds == "" {
		return cases, nil
	}
	wanted := strings.Split(o.kinds, ",")
	for _, k := range wanted {
		if !slices.ContainsFunc(cases, func(c aieval.Case) bool { return c.Kind == k }) {
			return nil, fmt.Errorf("no findings of the kind %q", k)
		}
	}
	return slices.DeleteFunc(cases, func(c aieval.Case) bool { return !slices.Contains(wanted, c.Kind) }), nil
}

func connect(o options) (llm.Provider, error) {
	key := ""
	if o.keyFile != "" {
		raw, err := os.ReadFile(o.keyFile)
		if err != nil {
			return nil, err
		}
		key = strings.TrimSpace(string(raw))
	}
	switch llm.ProviderType(o.provider) {
	case llm.ProviderTypeClaude:
		return llm.NewClaudeProvider(llm.ClaudeConfig{APIKey: key, Model: o.model, Timeout: o.timeout})
	case llm.ProviderTypeOpenAI:
		return llm.NewOpenAIProvider(llm.OpenAIConfig{APIKey: key, Model: o.model, Timeout: o.timeout})
	case llm.ProviderTypeGemini:
		return llm.NewGeminiProvider(llm.GeminiConfig{APIKey: key, Model: o.model, Timeout: o.timeout})
	case llm.ProviderTypeOpenAICompatible:
		return llm.NewOpenAICompatibleProvider(llm.OpenAICompatibleConfig{BaseURL: o.url, APIKey: key, Model: o.model, AllowPrivate: o.private, Timeout: o.timeout})
	}
	return nil, fmt.Errorf("unknown provider %q", o.provider)
}
