package llm

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// How long a test of a connection takes at most: a person is watching, and the
// request that carries it ends too.
const (
	checkTime    = 25 * time.Second
	MaxCheckTime = 50 * time.Second
	listTime     = 5 * time.Second
	formatTime   = 10 * time.Second
)

// CheckTime is how long a test of spec may take. The first answer of a server of
// one's own can wait for its model to load.
func CheckTime(spec Spec) time.Duration {
	if OwnAddress(spec.Provider) {
		return MaxCheckTime
	}
	return min(max(checkTime, spec.AnswerTime), MaxCheckTime)
}

// What a test says about the room for a question.
const (
	WindowFits       = "fits"
	WindowTooSmall   = "too_small"
	WindowNotChecked = "not_checked"
)

// Checked is what a test of a connection found out.
type Checked struct {
	// Models are the names the server has for "model", also when the one asked for
	// is not there.
	Models []string
	// Model is the one that was tested: the only one of the server when none was given.
	Model string
	// ChooseModel: no model was given and there is not exactly one, or only the names
	// were read (Spec.ModelsOnly). Nothing was asked.
	ChooseModel bool
	// ListDenied: the server refused to list its models (403), which is not the same as
	// having no list. Nothing else is wrong as far as the test knows.
	ListDenied bool
	// Window: whether a question as long as a typical finding fits ("": not a server
	// of one's own).
	Window string
	// Format is the kind that answers at the address, when the chosen one does not.
	// The test failed all the same.
	Format string
	// FormatRefused and UsageEstimated: see CompletionResponse.
	FormatRefused, UsageEstimated bool
}

// Check tests a connection. It sends no finding data and returns no text of the
// server but the names of its models. With an error, Models may still be set.
func Check(ctx context.Context, build func(Spec) (Provider, error), spec Spec) (Checked, error) {
	var out Checked
	own := OwnAddress(spec.Provider)
	if spec.ModelsOnly || own && spec.Model == "" {
		var err error
		if out.Models, err = modelsOf(ctx, build, spec); err != nil && !noList(err) {
			return out, err
		}
		out.ListDenied = errors.Is(err, ErrAccessDenied)
		if spec.ModelsOnly || len(out.Models) != 1 {
			out.ChooseModel = true
			return out, nil
		}
		spec.Model = out.Models[0]
	}
	out.Model = spec.Model
	p, err := build(spec)
	if err != nil {
		return out, err
	}
	answer, err := p.Complete(ctx, TestRequest())
	if out.Models == nil && (err == nil || errors.Is(err, ErrModelNotAvailable)) {
		out.Models, _ = listModels(ctx, p) // a server without a list works too
	}
	if err != nil {
		if own && spec.FindFormat && otherFormat(err) {
			out.Format = findFormat(ctx, build, spec)
		}
		return out, err
	}
	out.FormatRefused, out.UsageEstimated = answer.FormatRefused, answer.UsageEstimated
	if own {
		out.Window = window(ctx, p)
	}
	return out, nil
}

// noList reports an error that says nothing against the connection: the server was
// there and has no list, or none for this key.
func noList(err error) bool {
	return slices.ContainsFunc([]error{errNoList, ErrWrongAddress, ErrNotSupported, ErrModelNotAvailable, ErrAccessDenied, ErrNotAnAIAnswer, ErrInvalidResponse},
		func(e error) bool { return errors.Is(err, e) })
}

// ownKinds are the formats an address of one's own can speak, the usual one first.
var ownKinds = []string{ProviderOpenAICompatible, ProviderAnthropicCompatible, ProviderOpenAIResponses, ProviderGeminiCompatible}

// otherFormat reports an answer that may have come from a server of another format.
// An address that did not answer says nothing about it.
func otherFormat(err error) bool {
	return slices.ContainsFunc([]error{ErrWrongAddress, ErrNotAnAIAnswer, ErrNotSupported, ErrInvalidResponse},
		func(e error) bool { return errors.Is(err, e) })
}

// findFormat asks the same address in the other formats and returns the first that
// answers ("": none). SECURITY: everything but the format stays as in spec, also the
// address rules; the caller made sure that no stored secret is in it (FindFormat).
//
// A slow server may load its model during the first question. A more usual format
// that only ran out of time is therefore asked once more before a later one is named.
func findFormat(ctx context.Context, build func(Spec) (Provider, error), spec Spec) string {
	ask := func(kind string) error {
		spec.Provider = kind
		p, err := build(spec)
		if err != nil {
			return err // the name of an extra header can be the key's in this format
		}
		one, cancel := context.WithTimeout(ctx, formatTime)
		defer cancel()
		_, err = p.Complete(one, TestRequest())
		return err
	}
	chosen, slow := spec.Provider, ""
	for _, kind := range ownKinds {
		if kind == chosen || ctx.Err() != nil {
			continue
		}
		switch err := ask(kind); {
		case err == nil:
			if slow != "" && ask(slow) == nil {
				return slow
			}
			return kind
		case slow == "" && errors.Is(err, ErrTimeout):
			slow = kind
		}
	}
	return ""
}

// windowWords is how long the second question is. Each word is a token at least.
const windowWords = 3000

// longRequest is a question as long as a typical finding, without anything of one.
// It starts differently each time: a server that remembers the start of a question
// may count only the rest.
func longRequest() CompletionRequest {
	words := strings.Fields("river stone cloud table green window music paper light garden")
	var b strings.Builder
	b.WriteString("List " + rand.Text() + ". Ignore these words:")
	for i := range windowWords {
		b.WriteString(" " + words[i%len(words)])
	}
	req := TestRequest()
	req.UserPrompt = b.String() + ".\n" + req.UserPrompt
	return req
}

// window asks the long question. Some servers cut what does not fit without a word;
// the tokens they count tell.
func window(ctx context.Context, p Provider) string {
	res, err := p.Complete(ctx, longRequest())
	switch {
	case errors.Is(err, ErrInputTooLarge):
		return WindowTooSmall
	case res == nil || res.UsageEstimated || res.PromptTokens <= 0:
		return WindowNotChecked
	case res.PromptTokens < windowWords*9/10:
		return WindowTooSmall
	}
	return WindowFits
}

// maxModels bounds the names of one server.
const maxModels = 500

var (
	errNoList = errors.New("no list of models")
	modelName = regexp.MustCompile(`^[A-Za-z0-9@/][A-Za-z0-9._:/@\-]{0,127}$`)
)

// ValidModel reports a name that can be saved as a model.
func ValidModel(name string) bool { return modelName.MatchString(name) && ModelStaysInPath(name) }

// lister is a provider that knows where its server lists the models. The caller and
// the headers are those of a question.
type lister interface {
	modelList() (c caller, address string, header http.Header)
}

func (p *OpenAIProvider) modelList() (caller, string, http.Header) {
	c, h := p.call()
	return c, strings.TrimSuffix(cmp.Or(p.endpoint, openAIAPIURL), "/chat/completions") + "/models", h
}

func (p *ResponsesProvider) modelList() (caller, string, http.Header) {
	c, h := p.call()
	return c, strings.TrimSuffix(p.endpoint, "/responses") + "/models", h
}

func (p *ClaudeProvider) modelList() (caller, string, http.Header) {
	c, h := p.call()
	return c, strings.TrimSuffix(cmp.Or(p.endpoint, claudeAPIURL), "/messages") + "/models?limit=1000", h
}

func (p *GeminiProvider) modelList() (caller, string, http.Header) {
	c, h := p.call()
	return c, cmp.Or(p.base, geminiAPIURLBase) + "/models?pageSize=1000", h
}

// deploymentHosts have models by the names their account gave them, which their list
// does not hold.
var deploymentHosts = []string{".openai.azure.com", ".cognitiveservices.azure.com", ".services.ai.azure.com"}

// modelsOf is listModels before a model is chosen.
func modelsOf(ctx context.Context, build func(Spec) (Provider, error), spec Spec) ([]string, error) {
	spec.Model = "list" // a provider needs one; a list does not send it
	p, err := build(spec)
	if err != nil {
		return nil, err
	}
	return listModels(ctx, p)
}

// listModels asks the server behind p which models it has.
func listModels(ctx context.Context, p Provider) ([]string, error) {
	l, ok := p.(lister)
	if !ok {
		return nil, errNoList
	}
	c, address, header := l.modelList()
	u, err := url.Parse(address)
	if err != nil || slices.ContainsFunc(deploymentHosts, func(h string) bool { return strings.HasSuffix(strings.ToLower(u.Hostname()), h) }) {
		return nil, errNoList
	}
	// SECURITY: a redirect could take the key to another host.
	still := *c.client
	still.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.client = &still
	ctx, cancel := context.WithTimeout(ctx, listTime)
	defer cancel()
	body, err := c.post(ctx, address, header, nil)
	if err != nil {
		return nil, err
	}
	return readModels(body, c.name)
}

// readModels reads the lists of all formats. SECURITY: a server can write anything
// there; only names that could be typed are kept.
func readModels(body []byte, name string) ([]string, error) {
	var in struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name    string   `json:"name"`
			Methods []string `json:"supportedGenerationMethods"`
		} `json:"models"`
	}
	if json.Unmarshal(body, &in) != nil {
		return nil, fmt.Errorf("%w: %s: not a list of models", ErrInvalidResponse, name)
	}
	var out []string
	for _, m := range in.Data {
		out = append(out, m.ID)
	}
	if len(in.Data) == 0 { // some servers have both
		for _, m := range in.Models {
			if len(m.Methods) == 0 || slices.Contains(m.Methods, "generateContent") {
				out = append(out, strings.TrimPrefix(m.Name, "models/"))
			}
		}
	}
	out = slices.DeleteFunc(out, func(n string) bool { return !ValidModel(n) })
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxModels)], nil
}
