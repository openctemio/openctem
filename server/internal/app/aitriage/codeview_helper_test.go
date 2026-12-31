package aitriage

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/codeview"
	"github.com/openctemio/openctem/server/internal/app/codeview/codeviewtest"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// noLeaks is what codeview.Load gives where no file holds a leaked secret.
func noLeaks(findings ...*vulnerability.Finding) codeview.Hidden {
	h, err := codeview.Load(context.Background(), codeviewtest.Places{}, findings)
	if err != nil {
		panic(err)
	}
	return h
}
