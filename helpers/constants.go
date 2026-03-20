package helpers

import "github.com/consensys/gnark/frontend"

const (
	ReferenceIdPosition = 2

	// Position/order (not index) of name field in the data
	// i.e, name bytes will appear after 3rd 255
	NamePosition = 3
	DobPosition  = 4
	GenderPosition = 5
	PinCodePosition = 11
	StatePosition   = 13
	PhotoPosition   = 18

	MaxFieldByteSize = 31

	// Number of int chunks to pack the photo to
	// Photo can only be of max 32  * 31 bytes (packSize * fieldByteSize)
	PhotoPackSize = 32
)

func ReferenceIdPositionVar() frontend.Variable { return ReferenceIdPosition }

func NamePositionVar() frontend.Variable { return NamePosition }

func DobPositionVar() frontend.Variable { return DobPosition }

func GenderPositionVar() frontend.Variable { return GenderPosition }

func PinCodePositionVar() frontend.Variable { return PinCodePosition }

func StatePositionVar() frontend.Variable { return StatePosition }

func PhotoPositionVar() frontend.Variable { return PhotoPosition }

func MaxFieldByteSizeVar() frontend.Variable { return MaxFieldByteSize }

func PhotoPackSizeVar() frontend.Variable { return PhotoPackSize }
