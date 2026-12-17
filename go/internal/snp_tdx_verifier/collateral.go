package snptdxverifier

import (
	"context"
	"errors"

	"golang.org/x/sync/errgroup"
)

// An SNP report with an embedded certificate chain only needs the CRL.
type Collateral[T any] struct {
	CRL, VCEK, Chain T
}

func GetCollateral[T any](ctx context.Context, baseURL string, proof Prepared, fetch func(context.Context, string) (T, error)) (Collateral[T], error) {
	if proof.CRLPath == "" || (proof.VCEKPath == "") != (proof.ChainPath == "") {
		return Collateral[T]{}, errors.New("invalid AMD KDS paths")
	}
	group, ctx := errgroup.WithContext(ctx)
	var collateral Collateral[T]
	download := func(path string, dst *T) {
		group.Go(func() error {
			value, err := fetch(ctx, baseURL+path)
			*dst = value
			return err
		})
	}
	download(proof.CRLPath, &collateral.CRL)
	if proof.VCEKPath != "" {
		download(proof.VCEKPath, &collateral.VCEK)
		download(proof.ChainPath, &collateral.Chain)
	}
	if err := group.Wait(); err != nil {
		return Collateral[T]{}, err
	}
	return collateral, nil
}
