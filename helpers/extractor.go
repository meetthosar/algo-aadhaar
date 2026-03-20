
package helpers


import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/std/math/cmp"
	"github.com/consensys/gnark/std/math/uints"
)

const (
	photoChunksCount   = 32
	maxFieldByteSize   = 31
	photoMaxByteLength = photoChunksCount * maxFieldByteSize
)

type Extracted struct {
	Timestamp  frontend.Variable
	AgeAbove18 frontend.Variable
	Gender     frontend.Variable
	PinCode    frontend.Variable
	State      frontend.Variable
	Photo      [photoChunksCount]frontend.Variable
}

func digit(api frontend.API, b frontend.Variable) frontend.Variable {
	d := api.Sub(b, 48)
	bits := api.ToBinary(d, 4)
	_ = bits
	isLess10 := cmp.IsLess(api, d, 10)
	api.AssertIsEqual(isLess10, 1)
	return d
}

func digitsToInt(api frontend.API, bs ...frontend.Variable) frontend.Variable {
	out := frontend.Variable(0)
	for i := 0; i < len(bs); i++ {
		out = api.Add(api.Mul(out, 10), digit(api, bs[i]))
	}
	return out
}

func packBytesBE(api frontend.API, bs []frontend.Variable) frontend.Variable {
	out := frontend.Variable(0)
	for i := 0; i < len(bs); i++ {
		out = api.Add(api.Mul(out, 256), bs[i])
	}
	return out
}

func Extract(api frontend.API, data []uints.U8, dataLen frontend.Variable, delimiterIndices []frontend.Variable) (Extracted, error) {
	var out Extracted

	// Basic delimiter validation: each delimiterIndices[i] points to a 255 byte and indices are strictly increasing.
	for i := 0; i < len(delimiterIndices); i++ {
		idx := delimiterIndices[i]
		_ = api.ToBinary(idx, 11)
		if i > 0 {
			api.AssertIsEqual(cmp.IsLess(api, delimiterIndices[i-1], idx), 1)
		}
		val := frontend.Variable(0)
		for j := 0; j < len(data); j++ {
			isIdx := cmp.IsEqual(api, j, idx)
			val = api.Add(val, api.Mul(isIdx, data[j].Val))
		}
		api.AssertIsEqual(val, 255)
	}

	photoStart := delimiterIndices[17]
	photoStartPlus1 := api.Add(photoStart, 1)

	n255 := make([]frontend.Variable, len(data)+1)
	n255[0] = 0
	nDelimited := make([]frontend.Variable, len(data))

	for i := 0; i < len(data); i++ {
		is255 := cmp.IsEqual(api, data[i].Val, 255)
		beforePhoto := cmp.IsLess(api, i, photoStartPlus1)
		use := api.Mul(is255, beforePhoto)
		n255[i+1] = api.Add(n255[i], api.Mul(use, 255))
		nDelimited[i] = api.Add(data[i].Val, api.Mul(use, n255[i]))
	}

	year := digitsToInt(api, nDelimited[9], nDelimited[10], nDelimited[11], nDelimited[12])
	month := digitsToInt(api, nDelimited[13], nDelimited[14])
	day := digitsToInt(api, nDelimited[15], nDelimited[16])
	hour := digitsToInt(api, nDelimited[17], nDelimited[18])

	// NOTE: currently not converting to Unix time. This is a deterministic timestamp encoding (YYYYMMDDHH).
	out.Timestamp = api.Add(api.Add(api.Mul(year, 1000000), api.Mul(month, 10000)), api.Add(api.Mul(day, 100), hour))

	// DOB parsing (DD-MM-YYYY) field is expected to be 10 bytes.
	dobStart := delimiterIndices[3]
	dobEnd := delimiterIndices[4]
	api.AssertIsEqual(api.Sub(dobEnd, dobStart), 11)

	dobDay := make([]frontend.Variable, 2)
	dobMonth := make([]frontend.Variable, 2)
	dobYear := make([]frontend.Variable, 4)
	for i := 0; i < 2; i++ {
		dobDay[i] = 0
		dobMonth[i] = 0
	}
	for i := 0; i < 4; i++ {
		dobYear[i] = 0
	}
	for i := 0; i < len(data); i++ {
		isD0 := cmp.IsEqual(api, i, api.Add(dobStart, 1))
		isD1 := cmp.IsEqual(api, i, api.Add(dobStart, 2))
		dobDay[0] = api.Add(dobDay[0], api.Mul(isD0, nDelimited[i]))
		dobDay[1] = api.Add(dobDay[1], api.Mul(isD1, nDelimited[i]))

		isM0 := cmp.IsEqual(api, i, api.Add(dobStart, 4))
		isM1 := cmp.IsEqual(api, i, api.Add(dobStart, 5))
		dobMonth[0] = api.Add(dobMonth[0], api.Mul(isM0, nDelimited[i]))
		dobMonth[1] = api.Add(dobMonth[1], api.Mul(isM1, nDelimited[i]))

		for k := 0; k < 4; k++ {
			isY := cmp.IsEqual(api, i, api.Add(dobStart, 7+k))
			dobYear[k] = api.Add(dobYear[k], api.Mul(isY, nDelimited[i]))
		}
	}

	by := digitsToInt(api, dobYear...)
	bm := digitsToInt(api, dobMonth...)
	bd := digitsToInt(api, dobDay...)

	ageByYear := api.Sub(api.Sub(year, by), 1)
	monthGt := cmp.IsLess(api, bm, month)
	monthEq := cmp.IsEqual(api, bm, month)
	dayGt := cmp.IsLess(api, bd, api.Add(day, 1))
	isHigherDayOnSameMonth := api.Mul(monthEq, dayGt)
	age := api.Add(ageByYear, api.Add(monthGt, isHigherDayOnSameMonth))
	out.AgeAbove18 = cmp.IsLess(api, 18, age)

	genderStart := delimiterIndices[4]
	genderIndex := api.Add(genderStart, 1)
	gender := frontend.Variable(0)
	for i := 0; i < len(data); i++ {
		isIdx := cmp.IsEqual(api, i, genderIndex)
		gender = api.Add(gender, api.Mul(isIdx, data[i].Val))
	}
	out.Gender = gender

	pinStart := delimiterIndices[10]
	pinEnd := delimiterIndices[11]
	pinDigits := make([]frontend.Variable, 0, 6)
	for j := 0; j < 6; j++ {
		idx := api.Add(pinStart, 1+j)
		v := frontend.Variable(0)
		for i := 0; i < len(data); i++ {
			isIdx := cmp.IsEqual(api, i, idx)
			v = api.Add(v, api.Mul(isIdx, nDelimited[i]))
		}
		pinDigits = append(pinDigits, v)
	}
	out.PinCode = digitsToInt(api, pinDigits...)
	_ = pinEnd

	stateStart := delimiterIndices[12]
	stateEnd := delimiterIndices[13]
	stateBytes := make([]frontend.Variable, maxFieldByteSize)
	for j := 0; j < maxFieldByteSize; j++ {
		idx := api.Add(stateStart, 1+j)
		within := cmp.IsLess(api, idx, stateEnd)
		b := frontend.Variable(0)
		for i := 0; i < len(data); i++ {
			isIdx := cmp.IsEqual(api, i, idx)
			b = api.Add(b, api.Mul(isIdx, nDelimited[i]))
		}
		stateBytes[j] = api.Mul(within, b)
	}
	out.State = packBytesBE(api, stateBytes)

	photoEnd := api.Sub(dataLen, 1)
	for chunk := 0; chunk < photoChunksCount; chunk++ {
		chunkBytes := make([]frontend.Variable, maxFieldByteSize)
		for j := 0; j < maxFieldByteSize; j++ {
			offset := chunk*maxFieldByteSize + j
			idx := api.Add(photoStart, 1+offset)
			withinEnd := cmp.IsLessOrEqual(api, idx, photoEnd)
			b := frontend.Variable(0)
			for i := 0; i < len(data); i++ {
				isIdx := cmp.IsEqual(api, i, idx)
				b = api.Add(b, api.Mul(isIdx, nDelimited[i]))
			}
			chunkBytes[j] = api.Mul(withinEnd, b)
		}
		out.Photo[chunk] = packBytesBE(api, chunkBytes)
	}

	_ = photoMaxByteLength
	return out, nil
}

