package resourceinventory

// BoundFact associates a projected resource fact with the caller's saved inbound ID.
type BoundFact[T any] struct {
	Fact      T
	InboundID uint
}
