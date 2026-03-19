package main

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/poseidon2"
	"github.com/consensys/gnark/std/hash/sha2"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/emulated/emparams"
	"github.com/consensys/gnark/std/math/uints"
)

const (
	aadhaarRSABitsPerChunk = 121
	aadhaarRSAChunks       = 17
	aadhaarMaxDataLength   = 512 * 3
)

type RSAVerifier65537 struct {
	Modulus   emulated.Element[emparams.Mod1e4096]
	Signature emulated.Element[emparams.Mod1e4096]
	Message   emulated.Element[emparams.Mod1e4096]
}

func (v *RSAVerifier65537) Verify(api frontend.API) error {
	f, err := emulated.NewField[emparams.Mod1e4096](api)
	if err != nil {
		return err
	}

	modulus := f.NewElement(&v.Modulus)
	signature := f.NewElement(&v.Signature)
	message := f.NewElement(&v.Message)

	e := f.NewElement(big.NewInt(65537))
	res := f.ModExp(signature, e, modulus)
	f.AssertIsEqual(res, message)
	return nil
}

type AlgoAadharStruct struct {
	qrDataPadded       [aadhaarMaxDataLength]uints.U8 `gnark:",secret"`
	qrDataPaddedLength frontend.Variable              `gnark:",secret"`
	delimiterIndices   [18]frontend.Variable          `gnark:",secret"`
	signatureChunks    [aadhaarRSAChunks]frontend.Variable `gnark:",secret"`
	pubKeyChunks       [aadhaarRSAChunks]frontend.Variable `gnark:",secret"`

	revealAgeAbove18 frontend.Variable `gnark:",secret"`
	revealGender     frontend.Variable `gnark:",secret"`
	revealPinCode    frontend.Variable `gnark:",secret"`
	revealState      frontend.Variable `gnark:",secret"`

	// Public inputs
	nullifierSeed frontend.Variable `gnark:"public"`
	signalHash    frontend.Variable `gnark:"public"`

	pubkeyHash frontend.Variable `gnark:"public"`
	nullifier  frontend.Variable `gnark:"public"`
	timestamp  frontend.Variable `gnark:"public"`
	ageAbove18 frontend.Variable `gnark:"public"`
	gender     frontend.Variable `gnark:"public"`
	pinCode    frontend.Variable `gnark:"public"`
	state      frontend.Variable `gnark:"public"`
}

func (circuit *AlgoAadharStruct) Define(api frontend.API) error {
	// Assert qrDataPadded
	_ = api.ToBinary(circuit.qrDataPaddedLength, 11)


	// Verify RSA signature
	h, err := sha2.New(api)
	if err != nil {
		return err
	}
	h.Write(circuit.qrDataPadded[:])
	digest := h.FixedLengthSum(circuit.qrDataPaddedLength)

	f, err := emulated.NewField[emparams.Mod1e4096](api)
	if err != nil {
		return err
	}

	shaBits := make([]frontend.Variable, 0, 256)
	for i := 0; i < len(digest); i++ {
		b := api.ToBinary(digest[i].Val, 8)
		shaBits = append(shaBits, b...)
	}


	reversed := make([]frontend.Variable, 256)
	for i := 0; i < 256; i++ {
		reversed[i] = shaBits[255-i]
	}

	message := f.FromBits(reversed...)

	pubKeyBits := make([]frontend.Variable, 0, aadhaarRSAChunks*aadhaarRSABitsPerChunk)
	sigBits := make([]frontend.Variable, 0, aadhaarRSAChunks*aadhaarRSABitsPerChunk)
	for i := 0; i < aadhaarRSAChunks; i++ {
		pubKeyBits = append(pubKeyBits, api.ToBinary(circuit.pubKeyChunks[i], aadhaarRSABitsPerChunk)...)
		sigBits = append(sigBits, api.ToBinary(circuit.signatureChunks[i], aadhaarRSABitsPerChunk)...)
	}
	modulus := f.FromBits(pubKeyBits...)
	signature := f.FromBits(sigBits...)

	e := f.NewElement(big.NewInt(65537))
	res := f.ModExp(signature, e, modulus)
	f.AssertIsEqual(res, message)

	pubKeyHasher, err := poseidon2.NewMerkleDamgardHasher(api)
	if err != nil {
		return err
	}
	for i := 0; i < aadhaarRSAChunks; i++ {
		pubKeyHasher.Write(circuit.pubKeyChunks[i])
	}
	api.AssertIsEqual(circuit.pubkeyHash, pubKeyHasher.Sum())



	// Assert data between qrDataPaddedLength and maxDataLength is zero


	// Extract data from QR and compute nullifiers


	// Reveal extracted data

	// Calculate nullifier

	// Dummy square to prevent signal tampering (in rare cases where non-constrained inputs are ignored)
	return nil
}

func main() {}
