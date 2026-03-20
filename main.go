package main

import (
	"math/big"

	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/hash/sha2"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/math/emulated"
	"github.com/consensys/gnark/std/math/emulated/emparams"
	"github.com/consensys/gnark/std/math/uints"

	"algo-aadhar/helpers"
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
	QrDataPadded       [aadhaarMaxDataLength]frontend.Variable `gnark:",secret"`
	QrDataPaddedLength frontend.Variable                    `gnark:",secret"`
	DelimiterIndices   [18]frontend.Variable                `gnark:",secret"`
	SignatureChunks    [aadhaarRSAChunks]frontend.Variable   `gnark:",secret"`
	PubKeyChunks       [aadhaarRSAChunks]frontend.Variable   `gnark:",secret"`

	RevealAgeAbove18 frontend.Variable `gnark:",secret"`
	RevealGender     frontend.Variable `gnark:",secret"`
	RevealPinCode    frontend.Variable `gnark:",secret"`
	RevealState      frontend.Variable `gnark:",secret"`

	// Public inputs
	NullifierSeed frontend.Variable `gnark:"public"`
	SignalHash    frontend.Variable `gnark:"public"`

	PubkeyHash frontend.Variable `gnark:"public"`
	Nullifier  frontend.Variable `gnark:"public"`
	Timestamp  frontend.Variable `gnark:"public"`
	AgeAbove18 frontend.Variable `gnark:"public"`
	Gender     frontend.Variable `gnark:"public"`
	PinCode    frontend.Variable `gnark:"public"`
	State      frontend.Variable `gnark:"public"`
}

func (circuit *AlgoAadharStruct) Define(api frontend.API) error {
	// Assert qrDataPadded
	_ = api.ToBinary(circuit.QrDataPaddedLength, 11)

	qrDataU8 := make([]uints.U8, aadhaarMaxDataLength)
	for i := 0; i < aadhaarMaxDataLength; i++ {
		qrDataU8[i] = uints.U8{Val: circuit.QrDataPadded[i]}
	}

	for i := 0; i < aadhaarMaxDataLength; i++ {
		isInRange := cmp.IsLess(api, i, circuit.QrDataPaddedLength)
		isAfter := api.Sub(1, isInRange)
		api.AssertIsEqual(api.Mul(isAfter, circuit.QrDataPadded[i]), 0)
	}


	// Verify RSA signature
	h, err := sha2.New(api)
	if err != nil {
		return err
	}
	h.Write(qrDataU8)
	digest := h.FixedLengthSum(circuit.QrDataPaddedLength)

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
		pubKeyBits = append(pubKeyBits, api.ToBinary(circuit.PubKeyChunks[i], aadhaarRSABitsPerChunk)...)
		sigBits = append(sigBits, api.ToBinary(circuit.SignatureChunks[i], aadhaarRSABitsPerChunk)...)
	}
	modulus := f.FromBits(pubKeyBits...)
	signature := f.FromBits(sigBits...)

	e := f.NewElement(big.NewInt(65537))
	res := f.ModExp(signature, e, modulus)
	f.AssertIsEqual(res, message)

	pubKeyHasher, err := mimc.New(api)
	if err != nil {
		return err
	}
	for i := 0; i < aadhaarRSAChunks; i++ {
		pubKeyHasher.Write(circuit.PubKeyChunks[i])
	}
	api.AssertIsEqual(circuit.PubkeyHash, pubKeyHasher.Sum())

	extracted, err := helpers.Extract(api, qrDataU8, circuit.QrDataPaddedLength, circuit.DelimiterIndices[:])
	if err != nil {
		return err
	}

	// Reveal extracted data
	api.AssertIsEqual(api.Mul(circuit.RevealAgeAbove18, api.Sub(circuit.RevealAgeAbove18, 1)), 0)
	api.AssertIsEqual(api.Mul(circuit.RevealGender, api.Sub(circuit.RevealGender, 1)), 0)
	api.AssertIsEqual(api.Mul(circuit.RevealPinCode, api.Sub(circuit.RevealPinCode, 1)), 0)
	api.AssertIsEqual(api.Mul(circuit.RevealState, api.Sub(circuit.RevealState, 1)), 0)

	api.AssertIsEqual(circuit.Timestamp, extracted.Timestamp)
	api.AssertIsEqual(circuit.AgeAbove18, api.Mul(circuit.RevealAgeAbove18, extracted.AgeAbove18))
	api.AssertIsEqual(circuit.Gender, api.Mul(circuit.RevealGender, extracted.Gender))
	api.AssertIsEqual(circuit.PinCode, api.Mul(circuit.RevealPinCode, extracted.PinCode))
	api.AssertIsEqual(circuit.State, api.Mul(circuit.RevealState, extracted.State))

	// Calculate nullifier
	first16, err := mimc.New(api)
	if err != nil {
		return err
	}
	for i := 0; i < 16; i++ {
		first16.Write(extracted.Photo[i])
	}
	last16, err := mimc.New(api)
	if err != nil {
		return err
	}
	for i := 0; i < 16; i++ {
		last16.Write(extracted.Photo[i+16])
	}

	finalHasher, err := mimc.New(api)
	if err != nil {
		return err
	}
	finalHasher.Write(circuit.NullifierSeed, first16.Sum(), last16.Sum())
	api.AssertIsEqual(circuit.Nullifier, finalHasher.Sum())

	// Dummy square to prevent signal tampering (in rare cases where non-constrained inputs are ignored)
	_ = api.Mul(circuit.SignalHash, circuit.SignalHash)



	// Assert data between qrDataPaddedLength and maxDataLength is zero


	// Extract data from QR and compute nullifiers


	return nil
}

func main() {}
