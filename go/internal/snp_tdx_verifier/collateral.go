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

func GetCollateral[T any](ctx context.Context, baseURL string, paths CollateralPaths, fetch func(context.Context, string) (T, error)) (Collateral[T], error) {
	if paths.CRLPath == "" || (paths.VCEKPath == "") != (paths.ChainPath == "") {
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
	download(paths.CRLPath, &collateral.CRL)
	if paths.VCEKPath != "" {
		download(paths.VCEKPath, &collateral.VCEK)
		download(paths.ChainPath, &collateral.Chain)
	}
	if err := group.Wait(); err != nil {
		return Collateral[T]{}, err
	}
	return collateral, nil
}
