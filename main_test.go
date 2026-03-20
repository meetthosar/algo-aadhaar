package main

import (
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
)

func TestCircuitCompiles(t *testing.T) {
	var c AlgoAadharStruct
	_, err := frontend.Compile(ecc.BN254.ScalarField(), scs.NewBuilder, &c)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	_ = big.NewInt
}
