package transportshape

import shape "github.com/AviaryDevs/solovey-runtime/network/transportshape"

type (
	IPFamily     = shape.IPFamily
	OuterNetwork = shape.OuterNetwork
	OuterSocket  = shape.OuterSocket
	DialBinding  = shape.DialBinding
)

const (
	FamilyFromProfile = shape.FamilyFromProfile
	FamilyIPv4        = shape.FamilyIPv4
	FamilyIPv6        = shape.FamilyIPv6
	DNSFamilyIPv4     = shape.DNSFamilyIPv4
	DNSFamilyIPv6     = shape.DNSFamilyIPv6
	OuterTCP          = shape.OuterTCP
	OuterUDP          = shape.OuterUDP
	OuterTCPUDP       = shape.OuterTCPUDP
)
