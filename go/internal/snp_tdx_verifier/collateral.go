package snptdxverifier

import (
	"context"
	"errors"

	"golang.org/x/sync/errgroup"
)

// An SNP report with an embedded certificate chain only needs the CRL.
type Collateral struct {
	CRL         string
	VCEK, Chain *string
}

func GetCollateral(ctx context.Context, baseURL string, proof Prepared, fetch func(context.Context, string) (string, error)) (Collateral, error) {
	if proof.CRLPath == "" || (proof.VCEKPath == "") != (proof.ChainPath == "") {
		return Collateral{}, errors.New("invalid AMD KDS paths")
	}
	group, ctx := errgroup.WithContext(ctx)
	var collateral Collateral
	download := func(path string, dst *string) {
		group.Go(func() error {
			value, err := fetch(ctx, baseURL+path)
			*dst = value
			return err
		})
	}
	download(proof.CRLPath, &collateral.CRL)
	if proof.VCEKPath != "" {
		collateral.VCEK, collateral.Chain = new(string), new(string)
		download(proof.VCEKPath, collateral.VCEK)
		download(proof.ChainPath, collateral.Chain)
	}
	if err := group.Wait(); err != nil {
		return Collateral{}, err
	}
	return collateral, nil
}
